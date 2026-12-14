"""
콘솔에서 올린 배포물(앱 빌드) 하나 검사

1. 받기 전에 임시 폴더 여유를 본다: 크기 + 1 GiB(크기를 모르면 받는 동안 1 GiB마다 1 GiB 남았는지). 모자라면 ARTIFACT_DISK_SPACE
2. 흘려 받아 임시 파일에 두면서 SHA-256을 잰다(결과의 판 — 같은 내용이면 같은 판)
3. 같은 이름·같은 SHA-256·같은 탐지 정책으로 끝까지 읽은 결과가 검사 캐시에 있으면 다시 읽지 않고 그 결과를 쓴다.
   없으면 배포물 검사(늘 Rust 엔진)로 탐지만 얻는다. api는 저장하지 않고 찾은 키를 SaaS·클라우드에 묻지 않는다 —
   detection_save_service(확인 재료 봉인 → 작업자가 확인·저장)로 맡기고 기다린다.
   배포한 앱은 받은 누구나 꺼낼 수 있으니 노출은 공개다
4. 임시 파일은 닫으면 지워진다(받기·검사가 끝나거나 실패해도 부른 쪽이 닫는다)
한계: 요청 하나가 받기와 검사를 다 한다. 앞단 시간 한도를 넘는 큰 빌드는 응답이 끊겨도 검사는 끝까지 돌아 결과가 목록에 들어온다.
같은 내용이라도 이름이 다르면 다시 검사한다(결과 위치가 파일 이름으로 시작한다). 수십 GB는 연결로 받는다
"""

from __future__ import annotations

import asyncio
import hashlib
import shutil
import tempfile
import uuid
from dataclasses import replace

from cremore.engine.detection.detection_model import ResourceRef, SanitizedDetection
from cremore.engine.extraction import cache_digest
from cremore.engine.extraction.artifact_engine import GIB, artifact_policy_digest, limits_for
from cremore.engine.store.scan_store import ScanStore, stable_digest
from cremore.service import detection_save_service
from cremore.service.artifact_scan_service import (
    reusable,
    rust_engine,
    scan_artifact,
)
from cremore.service.service_error import ServiceError
from cremore.utils.failure import FailureReason

DISK_SPACE = "ARTIFACT_DISK_SPACE"
NAME_LIMIT = 256
# 콘솔 올리기의 검사 캐시 행이 쓰는 연결 ID(실제 연결 ID는 uuid4라 겹치지 않는다)
UPLOAD_CONNECTION = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:console-artifact-upload")


class Upload:
    """
    받는 중인 배포물: 임시 파일·SHA-256·받은 바이트 수

    Args:
        length: Content-Length 머리글 값 (없거나 숫자가 아니면 None — 크기를 모른다)
        directory: 임시 폴더 (None이면 설치 기본)
    """

    def __init__(self, length: str | None, directory: str | None = None, *, max_bytes: int = 64 * GIB) -> None:
        self.directory = directory or tempfile.gettempdir()
        self.expected = int(length) if length and length.isdigit() else None
        self.max_bytes = max_bytes
        if self.expected is not None and self.expected > max_bytes:
            raise ServiceError(FailureReason.TOO_LARGE, "ARTIFACT_UPLOAD_LIMIT")
        self._ensure_free(self.expected or 0)
        self.file = tempfile.TemporaryFile(dir=self.directory)  # noqa: SIM115 — 받기·검사가 끝나면 close()가 지운다
        self.sha256 = hashlib.sha256()
        self.size = self._checked = 0

    def _ensure_free(self, more: int) -> None:
        """`more` 바이트를 더 받고도 1 GiB가 남는지(모자라면 받지 않는다)"""
        if shutil.disk_usage(self.directory).free < more + GIB:
            raise ServiceError(FailureReason.UNAVAILABLE, DISK_SPACE)

    def write(self, chunk: bytes) -> None:
        """받은 조각 하나를 임시 파일에 쓰고 SHA-256에 더함(크기를 모르면 1 GiB마다 여유를 다시 본다)"""
        if len(chunk) > self.max_bytes - self.size:
            raise ServiceError(FailureReason.TOO_LARGE, "ARTIFACT_UPLOAD_LIMIT")
        if self.size + len(chunk) - self._checked >= GIB:
            self._ensure_free(len(chunk))
            self._checked = self.size + len(chunk)
        self.file.write(chunk)
        self.sha256.update(chunk)
        self.size += len(chunk)

    def close(self) -> None:
        """임시 파일 닫기(지워진다)"""
        self.file.close()


async def scan_upload(ctx, upload: Upload, name: str, actor: str) -> dict:
    """
    다 받은 배포물을 검사하고, 저장은 작업자에게 맡긴다(detection_save_service)

    Args:
        ctx: AppContext
        upload: 다 받은 Upload
        name: 올린 파일 이름 (결과 위치의 첫 마디)
        actor: 올린 사람 (대기 응답의 결과는 이 사람만 본다)

    Returns:
        dict: {"detections", "findings", "complete", "reason", "reasons", "sha256", "bytes", "reused"}.
            reused는 다시 읽지 않고 앞 결과를 썼을 때 True. 저장이 기다리는 시간 안에 끝나지 않으면
            reason SCAN_SAVE_PENDING과 작업 ID(detection_save_service.save)
    """
    # 검사(CPU·디스크)는 스레드에서, 저장을 기다리는 동안은 이벤트 루프에서
    resource, kept, complete, reasons, sealed, reused = await asyncio.to_thread(_detect, ctx, upload, name)
    extra = {"reasons": sorted(reasons), "sha256": resource.revision, "bytes": upload.size, "reused": reused}
    if not kept:
        return {"detections": 0, "findings": [], "complete": complete,
                "reason": None if complete else "SCAN_INCOMPLETE", **extra}
    saved = await detection_save_service.save(ctx.repo, resource, kept, complete=complete, actor=actor, sealed=sealed)
    return {**saved, **extra}


def _detect(ctx, upload: Upload, name: str):
    """
    검사만 한다(자격증명·노출에 쓰지 않고 찾은 키를 SaaS·클라우드에 묻지 않는다). 끝까지 읽은 결과는 검사 캐시에 둔다

    Returns:
        tuple: (resource, 저장할 탐지, 완전성, 불완전 사유, 확인 재료 봉투, 앞 결과를 썼는지)
    """
    from cremore.engine.github import scan_switch_store as scan_switches
    from cremore.engine.scanning import verification_switch_store as verification_switch

    if not name or len(name) > NAME_LIMIT or "\x00" in name or "/" in name or "\\" in name:
        raise ServiceError(FailureReason.INVALID, "artifact name must be a file name of 1-256 characters")
    if not upload.size:
        raise ServiceError(FailureReason.INVALID, "artifact is empty")
    if upload.expected is not None and upload.size != upload.expected:
        raise ServiceError(FailureReason.INVALID, "artifact length does not match Content-Length")
    repo, settings, orchestrator = ctx.repo, ctx.settings, ctx.orchestrator
    orchestrator.refresh_rules()
    engine = orchestrator.engine
    revision = upload.sha256.hexdigest()
    # 배포한 앱은 받은 누구나 꺼낼 수 있다: 올린 배포물도 공개 노출로 본다
    resource = ResourceRef(source_type="inline", resource=name, location=name, revision=revision, size=upload.size,
                           metadata={"exposure": "public"})
    verify = None if verification_switch.switch(repo)["enabled"] else False
    # 확인은 작업자가 한다(deferred — 엔진은 확인 재료만 모은다)
    deferred: dict = {}
    vconfig = replace(scan_switches.verify_config_for(orchestrator.config.verify, settings, repo), deferred=deferred)
    verifying = bool((vconfig or engine.config.verify).enabled and verify is not False)
    # 탐지 정책(규칙·ENGINE_EPOCH·추출 epoch·한도)이 바뀌면 digest가 달라져 다시 읽는다
    limits = limits_for(settings)
    digest = artifact_policy_digest(
        cache_digest(getattr(engine, "scan_digest", getattr(engine, "detection_digest", ""))), limits)
    key = (stable_digest([str(UPLOAD_CONNECTION), resource.source_type, name]), name, revision)
    store = ScanStore(repo)
    hit = store.cached(UPLOAD_CONNECTION, *key, digest)
    # 실시간 검증은 탐지가 있는 결과를 다시 읽는다(검증 결과는 캐시하지 않는다)
    reused = hit is not None and not (verifying and hit["detections"])
    if reused:
        detections = [SanitizedDetection(**item) for item in hit["detections"]]
        reasons, complete = set(hit["reasons"]), not hit["reasons"]
    else:
        upload.file.seek(0)
        scanned = scan_artifact(rust_engine(engine), upload.file, resource, verify=verify, verify_config=vconfig,
                                processes=getattr(settings, "artifact_scan_processes", 1), limits=limits)
        detections, reasons = scanned.detections, scanned.reasons
        complete = scanned.done and scanned.complete and not reasons
        if reusable(scanned, verifying=verifying):
            store.cache(UPLOAD_CONNECTION, *key, digest, detections, reasons={r: 1 for r in reasons}, fmt="artifact")
    kept = orchestrator.kept_detections(detections, resource)
    # 저장할 것이 없으면 확인할 것도 없다(모은 확인 재료는 메모리에서 버린다)
    return resource, kept, complete, reasons, detection_save_service.seal(settings, kept, deferred) if kept else [], reused
