"""
TLS 위의 syslog: RFC 5425 틀로 감싼 RFC 5424 메시지 (본문은 JSON·CEF·LEEF)

1. 이벤트를 RFC 5424 메시지로 만든다 (본문은 압축 JSON·CEF·LEEF 중 하나)
2. octet-counting(또는 lf) 틀을 씌운다
3. 상대가 닫은 연결은 버리고, 연결이 없으면 TLS 연결을 연다
4. 틀을 TLS 스트림에 쓴다

https://www.rfc-editor.org/rfc/rfc5424 (메시지), https://www.rfc-editor.org/rfc/rfc5425
(TLS 전송, octet-counting 틀, 포트 6514). ``framing: "lf"``는 RFC 6587 non-transparent 틀을 기대하는 수신기에
줄바꿈으로 끝나는 메시지를 보낸다. 메시지 본문은 압축 JSON, CEF(ArcSight), LEEF 2.0(QRadar) 중 하나이며 CEF·LEEF는
native 이벤트를 인코딩한다.

TLS는 늘 검증하고(시스템 CA 또는 ``ca_file``) TLS 1.2 이상이며, 상호 TLS용 클라이언트 인증서를 선택할 수 있다. syslog에는
응용 수준의 확인이 없다: 틀을 TLS 스트림에 쓰면 받아들여진 것이다. 쓰기 전마다 상대가 연결을 닫았는지 확인해, 오래된
연결이 이벤트를 조용히 삼키지 않고 새 연결로 바뀌게 한다. 쓰기에 실패하면 연결을 닫고, 다른 출력처럼 outbox가 다시
시도한다.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import select
import socket
import ssl
from collections.abc import Mapping
from datetime import UTC, datetime

from cremore.config import (
    SIEM_SINK_MAX_TIMEOUT_SECONDS,
    SIEM_SINK_TIMEOUT_SECONDS,
    SIEM_SYSLOG_DRAIN_READS,
)
from cremore.engine.siem.event_format_engine import syslog_severity, to_cef, to_leef
from cremore.engine.siem.sink_contract_model import DeliveryError, SinkProvider
from cremore.engine.siem.sinks.http_delivery_engine import json_line
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_OPTIONS = {"host", "port", "ca_file", "cert_file", "key_file", "server_name", "message_format", "framing",
            "facility", "app_name", "hostname", "timeout_seconds"}
_HOSTNAME = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z")
_PRINT = re.compile(r"[\x21-\x7e]+\Z")
_OCSF_SEVERITY = {6: 2, 5: 2, 4: 3, 3: 4, 2: 5, 1: 6, 0: 6}
MAX_MESSAGE_BYTES = 64 << 10


def _host(value) -> str:
    """DNS 이름 또는 IP 주소 검사 (IPv6은 대괄호로 감쌀 수 있다)"""
    if not isinstance(value, str) or not value:
        raise ValueError("SIEM_SYSLOG_HOST_INVALID")
    bare = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        return str(ipaddress.ip_address(bare))
    except ValueError as exc:
        logger.debug("_host: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    if _HOSTNAME.fullmatch(bare):
        return bare
    raise ValueError("SIEM_SYSLOG_HOST_INVALID")


def _file(value, code):
    """파일 경로 검사 (비었거나 제어 문자가 있으면 code)"""
    if not isinstance(value, str) or not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(code)
    return value


class SyslogTLSSink:
    """syslog TLS 출력 (syslog_tls)"""

    def __init__(self, options: Mapping[str, object], *, connect=socket.create_connection):
        """
        옵션을 검사하고 TLS 설정을 준비 (연결은 처음 보낼 때 연다)

        Args:
            options: host·port·ca_file·cert_file·key_file·server_name·message_format·framing·facility·app_name·hostname·
                timeout_seconds
            connect: TCP 연결 함수 (시험용)

        Raises:
            ValueError: SIEM_OPTIONS_INVALID·SIEM_SYSLOG_*_INVALID·SIEM_TIMEOUT_INVALID·SIEM_CA_INVALID·
                SIEM_CLIENT_CERT_INVALID·SIEM_TLS_CONFIGURATION_INVALID
        """
        if not isinstance(options, Mapping) or set(options) - _OPTIONS:
            raise ValueError("SIEM_OPTIONS_INVALID")
        host = _host(options.get("host"))
        port = options.get("port", 6514)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("SIEM_SYSLOG_PORT_INVALID")
        self._format = options.get("message_format", "json")
        if self._format not in ("json", "cef", "leef"):
            raise ValueError("SIEM_SYSLOG_FORMAT_INVALID")
        self._framing = options.get("framing", "octet-counting")
        if self._framing not in ("octet-counting", "lf"):
            raise ValueError("SIEM_SYSLOG_FRAMING_INVALID")
        facility = options.get("facility", 10)  # 10: security/authorization (RFC 5424 표 1)
        if type(facility) is not int or not 0 <= facility <= 23:
            raise ValueError("SIEM_SYSLOG_FACILITY_INVALID")
        app = options.get("app_name", "cremore")
        if not isinstance(app, str) or not _PRINT.fullmatch(app) or len(app) > 48:
            raise ValueError("SIEM_SYSLOG_APP_NAME_INVALID")
        name = options.get("hostname", socket.gethostname())
        name = name if isinstance(name, str) and _PRINT.fullmatch(name) and len(name) <= 255 else None
        if "hostname" in options and name is None:
            raise ValueError("SIEM_SYSLOG_HOSTNAME_INVALID")
        timeout = options.get("timeout_seconds", SIEM_SINK_TIMEOUT_SECONDS)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= SIEM_SINK_MAX_TIMEOUT_SECONDS:
            raise ValueError("SIEM_TIMEOUT_INVALID")
        server_name = _host(options.get("server_name", host))
        try:
            context = ssl.create_default_context(
                cafile=_file(options["ca_file"], "SIEM_CA_INVALID") if "ca_file" in options else None)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            if "cert_file" in options or "key_file" in options:
                context.load_cert_chain(_file(options.get("cert_file"), "SIEM_CLIENT_CERT_INVALID"),
                                        _file(options.get("key_file"), "SIEM_CLIENT_CERT_INVALID"))
        except ValueError:
            raise
        except (OSError, ssl.SSLError):
            logger.warning("__init__: handled exception", exc_info=True, extra=STACK_ONLY)
            raise ValueError("SIEM_TLS_CONFIGURATION_INVALID") from None
        self._address, self._server_name = (host, port), server_name
        self._context, self._timeout, self._connect = context, float(timeout), connect
        self._facility, self._app, self._hostname = facility, app, name or "-"
        self._sock = None

    def _open(self):
        """TCP 연결을 열고 TLS로 감쌈 (실패하면 SYSLOG_CONNECT_FAILED·SYSLOG_TLS_FAILED)"""
        try:
            raw = self._connect(self._address, timeout=self._timeout)
        except OSError:
            logger.warning("_open: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("SYSLOG_CONNECT_FAILED") from None
        try:
            sock = self._context.wrap_socket(raw, server_hostname=self._server_name)
            sock.settimeout(self._timeout)
            return sock
        except (OSError, ssl.SSLError):
            logger.warning("_open: handled exception", exc_info=True, extra=STACK_ONLY)
            raw.close()
            raise DeliveryError("SYSLOG_TLS_FAILED") from None

    def _stale(self) -> bool:
        """마지막 쓰기 뒤에 수신기가 연결을 닫았으면 True"""
        try:
            readable, _, _ = select.select([self._sock], [], [], 0)
            if not readable and not self._sock.pending():
                return False
            self._sock.setblocking(False)
            try:
                return self._sock.recv(1) == b""
            except (ssl.SSLWantReadError, BlockingIOError):
                logger.debug("_stale: handled exception", exc_info=True, extra=STACK_ONLY)
                return False
            finally:
                self._sock.settimeout(self._timeout)
        except (OSError, ValueError):
            logger.warning("_stale: handled exception", exc_info=True, extra=STACK_ONLY)
            return True

    def _message(self, event: dict) -> bytes:
        """이벤트를 RFC 5424 메시지 바이트로 (ASCII, 최대 64 KiB)"""
        ocsf = "class_uid" in event
        kind = (event.get("metadata") or {}).get("log_name") if ocsf else event.get("event_type")
        if not isinstance(kind, str) or not _PRINT.fullmatch(kind):
            raise DeliveryError("INVALID_EVENT")
        try:
            when = (datetime.fromtimestamp(event["time"] / 1000, UTC) if ocsf
                    else datetime.fromisoformat(event["occurred_at"]))
            if when.tzinfo is None:
                raise ValueError
        except (KeyError, TypeError, ValueError, OverflowError):
            logger.debug("_message: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("INVALID_EVENT_TIME") from None
        stamp = when.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
        level = _OCSF_SEVERITY.get(event.get("severity_id"), 6) if ocsf else syslog_severity(event)
        body = to_cef(event) if self._format == "cef" else to_leef(event) if self._format == "leef" else json_line(event)
        # HEADER: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID, STRUCTURED-DATA는 없다
        message = f"<{self._facility * 8 + level}>1 {stamp} {self._hostname} {self._app} - {kind[:32]} - {body}"
        encoded = message.encode("ascii", errors="strict")
        if len(encoded) > MAX_MESSAGE_BYTES:
            raise DeliveryError("INVALID_EVENT")
        return encoded

    def send(self, event: dict) -> None:
        """
        이벤트 하나를 syslog 틀로 써 보냄 (상대가 닫은 연결이면 새로 연다)

        Args:
            event: 가린 이벤트 (native 또는 OCSF)

        Raises:
            DeliveryError: INVALID_EVENT·INVALID_EVENT_TIME·SYSLOG_CONNECT_FAILED·SYSLOG_TLS_FAILED·SYSLOG_DELIVERY_FAILED
        """
        # 1. RFC 5424 메시지 만들기
        try:
            message = self._message(event)
        except UnicodeEncodeError:
            logger.debug("send: handled exception", exc_info=True, extra=STACK_ONLY)
            raise DeliveryError("INVALID_EVENT") from None
        # 2. 틀 씌우기
        frame = str(len(message)).encode() + b" " + message if self._framing == "octet-counting" else message + b"\n"
        # 3. 상대가 닫은 연결은 버리고 새로 연다
        if self._sock is not None and self._stale():
            self._drop()
        if self._sock is None:
            self._sock = self._open()
        # 4. 쓰기: 실패하면 연결을 닫고 outbox가 다시 시도하게 한다
        try:
            self._sock.sendall(frame)
        except (OSError, ssl.SSLError):
            logger.warning("send: handled exception", exc_info=True, extra=STACK_ONLY)
            self._drop()
            raise DeliveryError("SYSLOG_DELIVERY_FAILED") from None

    def _drop(self):
        """연결을 버림 (남은 데이터를 읽고 닫는다)"""
        sock, self._sock = self._sock, None
        if sock is None:
            return
        try:
            # 수신기가 보낸 것(TLS 1.3 세션 티켓)을 읽어, 읽지 않은 데이터 때문에 리셋되지 않고 스트림이 깔끔하게 닫히게 한다
            sock.setblocking(False)
            for _ in range(SIEM_SYSLOG_DRAIN_READS):
                if not sock.recv(65536):
                    break
        except (OSError, ssl.SSLError, ValueError) as exc:
            logger.debug("SyslogTLSSink._drop: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        try:
            sock.close()
        except OSError as exc:
            logger.debug("SyslogTLSSink._drop: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)

    def close(self) -> None:
        """연결을 닫음"""
        self._drop()


def _build(options):
    return SyslogTLSSink(options)


PROVIDER = SinkProvider(id="syslog_tls", build=_build)
