"""
SIEM 전달기(Exporter, 내보내기 프로세스)

1. 커밋된 이벤트를 스캔과 따로, 목적지마다 따로 전달한다
2. 목적지마다 전달 결과를 기록한다 (API 쪽 운영은 siem_destination_service)
3. 내보내기 프로세스(export): 설정 파일을 읽고 대기열을 한 묶음씩 비우며 생존 신호 파일을 갱신한다
    3-1. SIEM 전용 DB 역할만 쓴다. 스캔 테이블·수집 자격증명·스캐너 설정은 읽지 않는다

DB·플러그인 예외 문구에는 설정의 비밀이 들어 있을 수 있어 고정 코드만 로그에 남긴다.
"""

import copy
import logging
import time
from dataclasses import dataclass
from types import SimpleNamespace

from cremore.config import (
    SIEM_DELIVERY_BACKOFF_BASE_SECONDS,
    SIEM_DELIVERY_BACKOFF_FACTOR,
    SIEM_DELIVERY_BACKOFF_MAX_EXPONENT,
    SIEM_DELIVERY_BACKOFF_MAX_SECONDS,
    SIEM_DELIVERY_LEASE_SECONDS,
    SIEM_DELIVERY_RETRY_AFTER_MAX_SECONDS,
    SiemExportConfig,
    load_siem_config,
)
from cremore.engine.siem.event_format_engine import encode
from cremore.engine.siem.outbox_store import safe_code
from cremore.engine.siem.sink_contract_model import DeliveryError
from cremore.engine.siem.sink_registry_engine import load_provider, providers
from cremore.utils.database import Database
from cremore.utils.logger import STACK_ONLY
from cremore.utils.private_file import touch

logger = logging.getLogger(__name__)


@dataclass
class DeliveryCounts:
    """전달 한 회차의 결과 수 (전달·실패·임대 잃음·보류)"""

    delivered: int = 0
    failed: int = 0
    lease_lost: int = 0
    held: int = 0


class Exporter:
    """
    목적지마다 출력 어댑터(sink)로 SIEM 이벤트를 전달한다

    목적지 설정으로 어댑터를 만들고, 하나라도 만들 수 없으면 연 어댑터를 닫고 SIEM_SINK_CONFIGURATION_INVALID로 실패한다.

    Args:
        outbox: SIEM 발신 대기열 (SiemOutbox)
        config: SIEM 내보내기 설정
    """

    def __init__(self, outbox, config: SiemExportConfig):
        self.outbox, self.config = outbox, config
        self.sinks = {}
        self.forms = {destination.id: destination.format for destination in config.destinations}
        try:
            for destination in config.destinations:
                provider = load_provider(destination.provider, allow_plugins=tuple(config.allow_plugins))
                sink = provider.build(destination.options)
                self.sinks[destination.id] = sink
                if not callable(getattr(sink, "send", None)) or not callable(getattr(sink, "close", None)):
                    raise TypeError("SIEM_SINK_CONTRACT_INVALID")
        except Exception:  # 연 어댑터를 닫고 플러그인 설정 오류 문구는 가린다
            logger.warning("SIEM_SINK_CONFIGURATION_INVALID", exc_info=True, extra=STACK_ONLY)
            self.close()
            raise ValueError("SIEM_SINK_CONFIGURATION_INVALID") from None

    def run_once(self) -> DeliveryCounts:
        """
        목적지마다 한 묶음(batch_size개까지)을 하나씩 맡아 전달한다

        실패하면 그 목적지는 이번 회차를 멈추고, 지수 대기(어댑터가 준 재시도 시각 반영) 뒤 다시 시도하게 둔다.
        max_attempts를 넘으면 보류한다.

        Returns:
            DeliveryCounts: 전달·실패·임대 잃음·보류 수
        """
        counts = DeliveryCounts()
        # 어댑터마다 맡은 임대는 하나뿐이다. 느린 네트워크 요청 전에 큰 묶음을 맡으면 마지막 항목들이 보내기 전에 임대가
        # 끝난다
        # 1. 목적지마다 따로 전달한다 (한 목적지의 실패가 다른 목적지를 막지 않는다)
        for destination, sink in self.sinks.items():
            outcome, code = "IDLE", None
            for _ in range(self.config.batch_size):
                rows = self.outbox.claim(destination, limit=1, lease_seconds=SIEM_DELIVERY_LEASE_SECONDS)
                if not rows:
                    break
                row = rows[0]
                event, token = row["event"], row["token"]
                try:
                    sink.send(encode(copy.deepcopy(event), self.forms.get(destination, "native")))
                except Exception as exc:  # 이벤트는 재시도용으로 남기고 플러그인 진단 문구는 내보내지 않는다
                    # 어댑터 예외에는 응답 본문·URL·토큰이 있을 수 있어, 알려진 목록의 고정 코드만 남긴다
                    outcome, code = "FAILURE", safe_code(getattr(exc, "code", None))
                    delay = min(SIEM_DELIVERY_BACKOFF_MAX_SECONDS, SIEM_DELIVERY_BACKOFF_BASE_SECONDS * (SIEM_DELIVERY_BACKOFF_FACTOR ** min(row["attempts"], SIEM_DELIVERY_BACKOFF_MAX_EXPONENT)))
                    if isinstance(exc, DeliveryError):
                        hint = exc.retry_after_seconds
                        if type(hint) is int:
                            delay = max(delay, min(SIEM_DELIVERY_RETRY_AFTER_MAX_SECONDS, max(0, hint)))
                    hold = bool(self.config.max_attempts) and row["attempts"] >= self.config.max_attempts
                    owned = self.outbox.retry(destination, event["event_id"], token,
                                              error_code=code, delay_seconds=delay, hold=hold)
                    counts.failed += 1
                    counts.held += hold and owned
                    counts.lease_lost += not owned
                    logger.warning("%sSIEM_DELIVERY_FAILED destination=%s event_id=%s code=%s%s",
                                   "[!] " if hold else "", destination, event["event_id"], code, " held" if hold else "", exc_info=True, extra=STACK_ONLY)
                    break
                if self.outbox.acknowledge(destination, event["event_id"], token):
                    counts.delivered += 1
                    outcome = "SUCCESS"
                else:
                    counts.lease_lost += 1
                    logger.warning("SIEM_DELIVERY_LEASE_LOST destination=%s event_id=%s",
                                   destination, event["event_id"])
            # 2. 목적지마다 이번 회차의 결과를 기록한다
            try:
                self.outbox.record_status(destination, outcome, error_code=code)
            except Exception:  # 상태는 참고용이다. 전달 상태는 이미 저장됐다
                logger.warning("SIEM_STATUS_WRITE_FAILED destination=%s", destination, exc_info=True, extra=STACK_ONLY)
        return counts

    def close(self) -> None:
        """모든 출력 어댑터를 닫는다 (하나가 실패해도 나머지를 닫는다)"""
        for sink in self.sinks.values():
            try:
                sink.close()
            except Exception:  # 정리 하나가 실패해도 나머지 어댑터를 건너뛰면 안 된다
                logger.warning("SIEM_SINK_CLOSE_FAILED", exc_info=True, extra=STACK_ONLY)
        self.sinks.clear()


def _beat(path: str) -> None:
    """상태 검사가 보는 생존 신호 파일을 갱신한다 (경로가 없거나 쓰지 못해도 전달은 멈추지 않는다)"""
    if not path:
        return
    try:
        touch(path)
    except OSError:
        logger.warning("SIEM_HEARTBEAT_FILE_UNWRITABLE", exc_info=True, extra=STACK_ONLY)


def list_sinks() -> int:
    """
    설치된 출력 어댑터 이름을 한 줄씩 출력 (플러그인 코드는 import 하지 않는다)

    Returns:
        int: 종료 코드 (0 성공, 1 실패)
    """
    try:
        print("\n".join(sorted(providers())))
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception:  # 프로세스 경계: DB·플러그인 비밀을 감추고 0이 아닌 코드로 끝낸다
        logger.exception("SIEM_EXPORTER_FAILED", extra=STACK_ONLY)
        return 1


def export(config_path: str, *, database_url: str, isolated: bool, heartbeat: str, once: bool) -> int:
    """
    SIEM 대기열을 목적지마다 한 묶음씩 계속 전달

    Args:
        config_path: 목적지 JSON 파일 (자격증명은 환경변수 이름으로만 적는다)
        database_url: SIEM 전용 DB 역할의 접속 주소 (SIEM_DATABASE_URL)
        isolated: 격리 배포 여부 (ISOLATED_DEPLOYMENT, siem 역할의 권한을 시작할 때 확인한다)
        heartbeat: 묶음마다 갱신하는 생존 신호 파일 경로
        once: 목적지마다 한 묶음만 보내고 끝낼지

    Returns:
        int: 종료 코드 (0 성공·중단, 1 실패·전달 실패·임대 잃음)
    """
    engine = exporter = None
    try:
        # 3. 설정 파일을 읽고 대기열을 한 묶음씩 비운다
        config = load_siem_config(config_path)
        if not database_url:
            raise ValueError("SIEM_DATABASE_URL_REQUIRED")
        # DDL은 API·작업자의 스키마 확장이 맡는다. PostgreSQL 행 잠금에는 siem_events의 SELECT + UPDATE(event_id)가,
        # 전달 상태에는 siem_deliveries의 SELECT/INSERT/UPDATE가 필요하다. 스캔 테이블은 읽지 않는다
        from cremore.engine.siem.outbox_store import SiemOutbox
        from cremore.engine.store.repository import Repository

        # 3-1. SIEM 전용 DB 역할로만 연결한다
        engine = Database.engine(database_url)
        if isolated:
            from cremore.engine.store.schema_startup_engine import startup

            # schema_upgrade_service.ensure가 아니다: siem 역할은 installation_settings를 읽지 못한다 — 버전 검사는
            # 그 표를 읽는 api·worker·slack-events가 한다. siem 표는 db-upgrade 단계가 건드리지 않는다
            startup(SimpleNamespace(isolated_deployment=True), engine, runtime_role="siem")
        exporter = Exporter(SiemOutbox(Repository(engine)), config)
        while True:
            counts = exporter.run_once()
            _beat(heartbeat)
            logger.info("SIEM_BATCH delivered=%s failed=%s lease_lost=%s held=%s",
                        counts.delivered, counts.failed, counts.lease_lost, counts.held)
            if once:
                return int(bool(counts.failed or counts.lease_lost))
            time.sleep(config.poll_seconds)
    except KeyboardInterrupt:
        return 0
    except Exception:  # 프로세스 경계: DB·플러그인 비밀을 감추고 0이 아닌 코드로 끝낸다
        logger.exception("SIEM_EXPORTER_FAILED", extra=STACK_ONLY)
        return 1
    finally:
        if exporter is not None:
            exporter.close()
        if engine is not None:
            engine.dispose()
