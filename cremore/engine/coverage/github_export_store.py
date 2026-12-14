"""
GitHub 자격증명 Export의 App 설치별 예약과 Enterprise 전체 할당량 상태

GitHub는 export를 만든 주체만 그 export를 다시 읽게 한다(측정: 만든 PAT는 302, 다른 App의 Enterprise
설치는 모르는 ID와 같은 404). 그래서 예약은 App 설치마다 따로 두고 export는 만든 설치만 다시 쓴다. 그 이상은
주장하지 않는다.

setting 문서 하나(key_for)에 담는 것
- bindings: 자격증명 참조 digest → worker가 확인한 App 설치(app_id:installation_id)
- installations: 설치마다 단계(stage)·export_id·다음 생성 가능 시각
- quota_until: Enterprise 전체 429 대기 시각(어느 설치가 남겼든 모두 기다린다)
- legacy: 이전 형식의 handle(이 설치로 확인하기 전에는 귀속시키지 않는다)
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta

from cremore.config import GITHUB_EXPORT_INTERVAL as INTERVAL
from cremore.config import (
    GITHUB_EXPORT_RETRY_MAX_SECONDS,
    GITHUB_EXPORT_RETRY_MIN_SECONDS,
)
from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.store.settings_store import locked_settings
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc

logger = logging.getLogger(__name__)

ACTOR = "github-export"
_STAGES = {"reserved", "submitting", "queued", "reading", "complete", "quota_wait", "submission_unknown", "rejected", "failed"}


def _reusable(state):
    """export를 다시 읽어 쓸 수 있는 상태인지(만료·신원 변경·내용 변경·실패·권한 거절이 아니면)"""
    return bool(state.get("export_id") and not state.get("not_reusable") and state.get("error") not in {
        "github_export_expired", "github_export_identity_changed", "github_export_snapshot_changed",
        "github_export_content_changed", "github_export_failed", "github_export_unavailable_or_not_authorized",
        "github_http_403"})


def applicable(spec):
    """
    연결이 GitHub Enterprise 자격증명 Export를 쓰는지

    Args:
        spec: MetadataConnectionSpec 또는 그 dict

    Returns:
        bool: schema 2 GitHub enterprise 모드에서 발급 목록(github_inventory)을 읽으면 True
    """
    raw = spec.model_dump() if hasattr(spec, "model_dump") else spec
    return (raw.get("provider") == "github" and raw.get("schema_version") == 2
            and raw.get("options", {}).get("mode") == "enterprise"
            and raw.get("options", {}).get("github_inventory", True))


def key_for(spec):
    """
    Enterprise 하나의 export 상태 setting 키(origin과 enterprise로 정해짐)

    Args:
        spec: MetadataConnectionSpec 또는 그 dict (enterprise scope가 있어야 함)

    Returns:
        str: 'github-export:<sha256>'
    """
    raw = spec.model_dump() if hasattr(spec, "model_dump") else spec
    enterprise = next(scope["id"] for scope in raw["scopes"] if scope["kind"] == "enterprise")
    identity = raw["origin"].lower().rstrip("/") + "|" + enterprise.casefold()
    return "github-export:" + hashlib.sha256(identity.encode()).hexdigest()


def _binding(spec):
    """App 자격증명 참조(app_id·private_key·installation_id)의 digest"""
    raw = spec.model_dump() if hasattr(spec, "model_dump") else spec
    refs = {key: value for key, value in raw.get("secret_refs", {}).items()
            if key in {"app_id", "private_key", "installation_id"}}
    return "credential:" + hashlib.sha256(json.dumps(refs, sort_keys=True).encode()).hexdigest()


def _document(repo, key):
    """export 상태 문서를 읽음(최상위에 stage가 있는 이전 형식은 legacy로 감쌈)"""
    value = dict((repo.get_setting(key) or {}).get("value") or {})
    if "stage" in value:
        # 이전 형식 handle은 이 설치로 확인한 뒤에야 귀속시킨다.
        return {"legacy": value,
                "quota_until": value.get("next_create_at") if value["stage"] == "quota_wait" else None,
                "submission_unknown_until": value.get("next_create_at")
                    if value["stage"] in {"reserved", "submitting", "submission_unknown"} else None}
    return value


def _state_for(repo, spec):
    """
    이 연결이 쓰는 App 설치의 export 상태

    Args:
        repo: 저장소
        spec: MetadataConnectionSpec 또는 그 dict

    Returns:
        dict: 설치 상태에 Enterprise 전체 대기 시각(quota_until 등)을 더한 것, 해당 없는 연결이면 빈 dict
    """
    if not applicable(spec):
        return {}
    document = _document(repo, key_for(spec))
    binding = _binding(spec)
    identity = document.get("bindings", {}).get(binding, binding)
    state = dict(document.get("installations", {}).get(identity, {}))
    if document.get("quota_until"):
        state["quota_until"] = document["quota_until"]
    if document.get("submission_unknown_until"):
        state["submission_unknown_until"] = document["submission_unknown_until"]
    return state


def _eligible(state):
    """next_create_at·quota_until·submission_unknown_until 중 가장 늦은 시각(없으면 None)"""
    values = [utc(datetime.fromisoformat(state[key])) for key in
              ("next_create_at", "quota_until", "submission_unknown_until") if state.get(key)]
    return max(values) if values else None


def next_create_at(repo, spec):
    """
    새 export를 만들 수 있는 가장 이른 시각

    Args:
        repo: 저장소
        spec: MetadataConnectionSpec 또는 그 dict

    Returns:
        datetime | None: 생성 가능 시각, 기다릴 이유가 없으면 None
    """
    return _eligible(_state_for(repo, spec))


def public_state(repo, spec, *, now=None):
    """
    콘솔에 보여 줄 export 상태(export_id·서명 URL은 담지 않는다)

    Args:
        repo: 저장소
        spec: MetadataConnectionSpec 또는 그 dict
        now: 기준 시각 (없으면 현재 UTC)

    Returns:
        dict: 단계·시각·오류와 creation_allowed·reuse_available·request_blocked_reason, 해당 없는 연결이면 빈 dict
    """
    state = _state_for(repo, spec)
    if not state:
        return {}
    now = utc(now or datetime.now(UTC))
    eligible = _eligible(state)
    waiting = eligible is not None and now < eligible
    quota = bool(state.get("quota_until") and now < utc(datetime.fromisoformat(state["quota_until"])))
    attempt = state.get("attempt", state)
    return {**{key: attempt[key] for key in ("stage", "as_of", "submitted_at", "last_success_at", "error",
                                            "last_attempt_at", "installation", "creator")
               if attempt.get(key) is not None},
            **({"next_create_at": eligible.isoformat()} if eligible else {}),
            "creation_allowed": not waiting,
            "reuse_available": bool(waiting and not quota and _reusable(state)),
            "request_blocked_reason": request_refusal(repo, spec, now=now, state=state)}


def request_refusal(repo, spec, *, now=None, state=None):
    """
    수집 요청을 지금 받으면 export 대기에 걸리는지 미리 알려 줌(읽기 전용)

    최종 판단은 lease 확인 아래의 worker 예약(ExportControl.reserve)이 한다.

    Args:
        repo: 저장소
        spec: MetadataConnectionSpec 또는 그 dict
        now: 기준 시각 (없으면 현재 UTC)
        state: 이미 읽은 _state_for 결과 (없으면 새로 읽음)

    Returns:
        str | None: GITHUB_EXPORT_QUOTA_WAIT·GITHUB_EXPORT_SUBMISSION_UNKNOWN, 막히지 않으면 None
    """
    state = _state_for(repo, spec) if state is None else state
    now = utc(now or datetime.now(UTC))
    if state.get("quota_until") and now < utc(datetime.fromisoformat(state["quota_until"])):
        return "GITHUB_EXPORT_QUOTA_WAIT"
    if (state.get("submission_unknown_until")
            and now < utc(datetime.fromisoformat(state["submission_unknown_until"]))):
        return "GITHUB_EXPORT_SUBMISSION_UNKNOWN"
    if (not state.get("next_create_at") or now >= utc(datetime.fromisoformat(state["next_create_at"]))
            or _reusable(state)):
        return None
    return ("GITHUB_EXPORT_SUBMISSION_UNKNOWN" if state.get("stage") in {"submitting", "submission_unknown"}
            else "GITHUB_EXPORT_QUOTA_WAIT")


def job_state(repo, job):
    """
    metadata 수집 작업에 붙여 보여 줄 현재 Enterprise export 상태(export handle·서명 URL은 담지 않는다)

    Args:
        repo: 저장소
        job: 작업

    Returns:
        dict | None: public_state 결과, metadata 작업이 아니거나 연결 revision이 바뀌었으면 None
    """
    from cremore.engine.coverage import METADATA_JOB_KIND
    from cremore.engine.coverage.metadata_store import MetadataStore

    if job.kind != METADATA_JOB_KIND or not job.payload.get("coverage_connection_id"):
        return None
    row = MetadataStore(repo).get(uuid.UUID(job.payload["coverage_connection_id"]))
    if row is None or row["revision"] != job.payload.get("coverage_revision") or not applicable(row["spec"]):
        return None
    return public_state(repo, row["spec"])


class ExportControl:
    """
    worker가 lease 확인(context) 아래에서 쓰는 export 예약·상태 저장

    SaaS·클라우드 adapter는 이 객체만 받으며 저장소나 SQL을 import하지 않는다. 모든 쓰기는 설치 잠금 행 아래에서 한다.
    """

    def __init__(self, repo, spec, job_id, *, context, now=None):
        """
        자격증명 참조에 묶인 App 설치를 읽고 잠금 부모 행을 준비

        Args:
            repo: 저장소
            spec: MetadataConnectionSpec
            job_id: 이 수집 작업 ID (예약 소유 확인용)
            context: lease를 확인한 저장소를 여는 함수
            now: 현재 시각 함수 (없으면 UTC 현재)
        """
        self.repo, self.key, self.job_id = repo, key_for(spec), str(job_id)
        self.context, self.now = context, now or (lambda: datetime.now(UTC))
        self.lock = self.key + ":lock"
        self.binding = _binding(spec)
        document = _document(repo, self.key)
        self.identity = document.get("bindings", {}).get(self.binding, self.binding)
        self.installation = document.get("installations", {}).get(self.identity, {}).get(
            "installation", {"credential_identity": self.binding})
        if repo.get_setting(self.lock) is None:
            repo.claim_slot(self.lock, 0, ACTOR)

    def bind_identity(self, identity):
        """
        자격증명 참조를 worker가 확인한 App 설치에 묶음

        Args:
            identity: {'app_id': ..., 'installation_id': ...} (양의 정수 문자열, 아니면 GITHUB_EXPORT_STATE_INVALID)
        """
        if (set(identity) != {"app_id", "installation_id"}
                or any(not re.fullmatch(r"[1-9][0-9]{0,39}", str(value)) for value in identity.values())):
            raise CoverageError("GITHUB_EXPORT_STATE_INVALID")
        self.installation = {key: str(value) for key, value in identity.items()}
        self.identity = self.installation["app_id"] + ":" + self.installation["installation_id"]
        with self.context() as repo, locked_settings(repo, setting_key=self.lock) as bound:
            document = _document(bound, self.key)
            document.setdefault("bindings", {})[self.binding] = self.identity
            bound.put_setting(self.key, document, ACTOR)

    def reserve(self):
        """
        새 export를 만들 자리를 예약

        Enterprise 할당량 대기·제출 결과 불명 대기 중이면 그 단계를, 다시 쓸 수 있는 이 설치의 export가 있으면
        queued와 그 export를 돌려준다. 만들 수 있으면 예약하고 다음 생성 가능 시각을 INTERVAL 뒤로 둔다.

        Returns:
            dict: {'stage': reserved·queued·quota_wait·submission_unknown, ...}
        """
        now = utc(self.now())
        with self.context() as repo, locked_settings(repo, setting_key=self.lock) as bound:
            document = _document(bound, self.key)
            current = document.setdefault("installations", {}).get(self.identity, {})
            if document.get("quota_until") and now < utc(datetime.fromisoformat(document["quota_until"])):
                return {"stage": "quota_wait", "next_create_at": document["quota_until"]}
            if (document.get("submission_unknown_until")
                    and now < utc(datetime.fromisoformat(document["submission_unknown_until"]))):
                return {"stage": "submission_unknown", "next_create_at": document["submission_unknown_until"]}
            eligible = utc(datetime.fromisoformat(current["next_create_at"])) if current.get("next_create_at") else now
            if now < eligible:
                if _reusable(current):
                    return {"stage": "queued", **{key: current[key] for key in
                        ("export_id", "as_of", "submitted_at", "warnings", "creator") if key in current}}
                if current.get("job_id") == self.job_id and current.get("stage") == "reserved":
                    return {"stage": "reserved"}
                stage = "submission_unknown" if current.get("stage") in {"submitting", "submission_unknown"} else "quota_wait"
                return {"stage": stage, "next_create_at": eligible.isoformat()}
            legacy = document.get("legacy", {})
            if not current and legacy.get("export_id") and not legacy.get("creator"):
                return {"stage": "queued", **{key: legacy[key] for key in
                    ("export_id", "as_of", "submitted_at", "warnings") if key in legacy}}
            current = {"stage": "reserved", "job_id": self.job_id, "installation": self.installation,
                       "creator": self.installation, "last_attempt_at": now.isoformat(),
                       "next_create_at": (now + INTERVAL).isoformat(),
                       **({"last_success_at": current["last_success_at"]} if current.get("last_success_at") else {})}
            document["installations"][self.identity] = current
            bound.put_setting(self.key, document, ACTOR)
            return {"stage": "reserved"}

    def confirm_read(self, export_id):
        """
        만든 설치가 기록되지 않은 export를, GitHub가 이 설치의 조회를 받아들인 뒤에만 이 설치에 귀속

        Args:
            export_id: 조회에 성공한 export ID

        Returns:
            bool: 이 설치의 export로 확인했으면 True
        """
        with self.context() as repo, locked_settings(repo, setting_key=self.lock) as bound:
            document = _document(bound, self.key)
            installations = document.setdefault("installations", {})
            current = installations.get(self.identity, {})
            if current.get("export_id") == export_id and current.get("creator") == self.installation:
                return True
            legacy = document.get("legacy", {})
            if current or legacy.get("export_id") != export_id or legacy.get("creator"):
                return False
            legacy["creator"] = self.installation
            installations[self.identity] = {
                **{key: legacy[key] for key in ("export_id", "as_of", "submitted_at", "next_create_at", "warnings")
                   if key in legacy},
                "stage": "queued", "job_id": self.job_id, "installation": self.installation,
                "creator": self.installation, "last_attempt_at": utc(self.now()).isoformat()}
            bound.put_setting(self.key, document, ACTOR)
            return True

    def quota_wait_seconds(self):
        """
        GitHub Enterprise 전체 429 대기의 남은 초(어느 설치가 남겼든)

        Returns:
            float: 남은 초, 대기가 없으면 0
        """
        until = _document(self.repo, self.key).get("quota_until")
        left = (utc(datetime.fromisoformat(until)) - utc(self.now())).total_seconds() if until else 0
        return max(0, left)

    def save(self, state):
        """
        adapter가 보낸 export 상태를 검사해 저장

        허용한 필드(단계·export_id·시각·소문자 오류 코드·경고 여부)만 형식을 확인해 남긴다. 예약을 소유하지 않은
        작업은 같은 export의 실패만 기록하며 만든 설치의 예약을 바꾸지 않는다. quota_wait는 Enterprise 전체 대기를
        최소 24시간으로 늘린다.

        Args:
            state: {'stage': ..., 'export_id': ..., 'as_of': ..., 'error': ..., 'retry_after_seconds': ...}
        """
        stage = state.get("stage")
        if stage not in _STAGES:
            raise CoverageError("GITHUB_EXPORT_STATE_INVALID")
        safe = {"stage": stage}
        if "export_id" in state:
            if not isinstance(state["export_id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", state["export_id"]):
                raise CoverageError("GITHUB_EXPORT_STATE_INVALID")
            safe["export_id"] = state["export_id"]
        for field in ("as_of", "submitted_at"):
            if field == "as_of" and field in state and state[field] is None:
                safe[field] = None  # GitHub 문서상 확인된 export의 as_of는 null일 수 있다.
            elif field in state:
                try:
                    parsed = datetime.fromisoformat(state[field])
                    if parsed.tzinfo is None:
                        raise ValueError
                    safe[field] = utc(parsed).isoformat()
                except (ValueError, TypeError):
                    logger.debug("save: handled exception", exc_info=True, extra=STACK_ONLY)
                    raise CoverageError("GITHUB_EXPORT_STATE_INVALID") from None
        if "export_id" in safe and "as_of" not in safe:
            raise CoverageError("GITHUB_EXPORT_STATE_INVALID")
        if "error" in state:
            if not isinstance(state["error"], str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,95}", state["error"]):
                raise CoverageError("GITHUB_EXPORT_STATE_INVALID")
            safe["error"] = state["error"]
        if "warnings" in state:
            safe["warnings"] = ["github_inventory_metadata_incomplete"] if state["warnings"] else []
        with self.context() as repo, locked_settings(repo, setting_key=self.lock) as bound:
            document = _document(bound, self.key)
            installations = document.setdefault("installations", {})
            current = dict(installations.get(self.identity, {}))
            owner = current.get("job_id") == self.job_id
            if not owner:
                source = next((item for item in [*installations.values(), document.get("legacy", {})]
                               if safe.get("export_id") and item.get("export_id") == safe["export_id"]), None)
                if not safe.get("error"):
                    if source is None:
                        raise CoverageError("GITHUB_EXPORT_RESERVATION_LOST")
                    return
                # 읽은 쪽의 실패를 기록하되 만든 설치의 예약은 바꾸지 않는다.
                safe["creator"] = (source or {}).get("creator", {"unknown": True})
                if safe["creator"] != self.installation:
                    safe["not_reusable"] = True
                    safe.pop("submitted_at", None)
                    safe["as_of"] = None
            if owner and current.get("export_id") and safe.get("export_id") != current["export_id"]:
                raise CoverageError("GITHUB_EXPORT_ID_CHANGED")
            changed = {**current, **safe, "installation": self.installation,
                       "last_attempt_at": utc(self.now()).isoformat()}
            if owner and safe.get("submitted_at"):
                changed["next_create_at"] = (datetime.fromisoformat(safe["submitted_at"]) + INTERVAL).isoformat()
            if stage == "rejected":
                changed["next_create_at"] = utc(self.now()).isoformat()
            if stage == "quota_wait":
                seconds = state.get("retry_after_seconds", GITHUB_EXPORT_RETRY_MIN_SECONDS)
                if isinstance(seconds, bool) or not isinstance(seconds, int) or not 0 < seconds <= GITHUB_EXPORT_RETRY_MAX_SECONDS:
                    raise CoverageError("GITHUB_EXPORT_STATE_INVALID")
                until = utc(self.now()) + timedelta(seconds=max(GITHUB_EXPORT_RETRY_MIN_SECONDS, seconds))
                if document.get("quota_until"):
                    until = max(until, datetime.fromisoformat(document["quota_until"]))
                document["quota_until"] = until.isoformat()
            if stage == "complete":
                changed["last_success_at"] = utc(self.now()).isoformat()
                changed.pop("error", None)
            if not owner and current and (not safe.get("export_id") or current.get("export_id") != safe["export_id"]):
                changed = {**current, "attempt": {**safe, "installation": self.installation,
                                                  "last_attempt_at": utc(self.now()).isoformat()}}
            elif owner:
                changed.pop("attempt", None)
                if not safe.get("error"):
                    changed.pop("error", None)
            installations[self.identity] = changed
            bound.put_setting(self.key, document, ACTOR)
