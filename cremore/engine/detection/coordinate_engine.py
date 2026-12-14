"""SaaS·클라우드 위치의 표시 형식. 봉인 키와 원본은 여기에 두지 않는다."""

import hashlib
import re

from cremore.engine.detection.safe_text_checker import safe_fact_text

PREFIX = "[protected coordinate "
_REF = re.compile(r"\[protected coordinate [0-9a-f]{64}\]")
SOURCES = {"s3", "github", "gitlab", "svn", "s3_compatible", "jenkins", "teams", "gitea", "bitbucket", "ec2"}
RESOURCE_TYPES = {"GITHUB_REPOSITORY", "GITLAB_PROJECT", "S3_BUCKET", "SVN_REPOSITORY", "S3_COMPATIBLE_BUCKET", "JENKINS_JOB",
                  "TEAMS_TEAM", "GITEA_REPOSITORY", "BITBUCKET_REPOSITORY", "EC2_SERVERS"}
META_FIELDS = frozenset(
    {"history_ref", "history_branch", "revision", "source_instance", "github_host", "commit_sha", "blob_sha", "external_url",
     "server_url"}
)
EXPOSURE_FIELDS = ("resource_name", "location", "resource_arn", "object_version")
# 목록·계획·작업에 쓰이는 공개 좌표. 인증 재료·커밋 ID·식별 필드는 이 저장소의 대상이 아니다.
FIELDS = frozenset(
    (
        *EXPOSURE_FIELDS,
        *META_FIELDS,
        "provider_instance_id",
        "organization_id",
        "repo",
        "owner",
        "group",
        "project",
        "bucket",
        "manifest_bucket",
        "manifest_key",
        "prior_manifest_key",
        "display_name",
        "provider_resource_id",
        "canonical_reference",
        "default_branch",
        "resource",
        "path",
        "branch",
        "key",
        "prefix",
        "version",
        "start_after",
        "key_after",
        "key_until",
        "key_ranges",
        "retry",
        "exact_keys",
        "exact_paths",
        "paths",
        "excluded_paths",
        "prefixes",
        "excluded_prefixes",
        "keys",
        "failed_keys",
        "last_key",
        "resume_after",
        "start_key",
        "resume_start",
        "inspection_gaps",
        "carried_gaps",
        "subject",
        "root",
        "reference",
        "patterns",
        "q",
        "canonical_url",
        "ref",
        "source_url",
        "url",
        "description",
        "topics",
        "repository",
    )
)


def protected(value):
    return isinstance(value, str) and _REF.fullmatch(value) is not None


def display(value):
    """실제 위치마다 고정된 표시를 써서 서로 다른 파일의 집계와 기존 행 식별을 유지한다."""
    if (
        not isinstance(value, str)
        or not value
        or (not value.startswith(PREFIX) and safe_fact_text(value) is not None)
    ):
        return value
    return PREFIX + hashlib.sha256(value.encode()).hexdigest() + "]"


def map_fields(value, convert, field=None):
    """계획·카탈로그의 좌표만 순회한다. 같은 모양을 유지하며 서비스 이름을 바꾸지 않는다."""
    if isinstance(value, list):
        return [map_fields(item, convert, field) for item in value]
    if isinstance(value, dict):
        if field == "done":
            return {convert(key): item for key, item in value.items()}
        return {key: map_fields(item, convert, key) for key, item in value.items()}
    return convert(value) if field in FIELDS and isinstance(value, str) else value


def public(value):
    return value if protected(value) else display(value)


_MAX_VISIBLE_COORDINATES = 16_384


def batch_public():
    """한 번의 조회에서 공개 가능하다고 판정한 동일 문자열만 재사용한다."""
    visible: set[str] = set()

    def convert(value):
        if not isinstance(value, str) or not value or protected(value):
            return value
        if value in visible:
            return value
        result = display(value)
        # 가려진 좌표의 원문은 보관하지 않는다. 상한을 넘으면 기존 검사만 수행한다.
        if result == value and len(visible) < _MAX_VISIBLE_COORDINATES:
            visible.add(value)
        return result

    return convert


def exposure_fields(value, convert):
    fields = {key: convert(value.get(key)) for key in EXPOSURE_FIELDS}
    metadata = value.get("metadata") or {}
    fields["metadata"] = {
        key: convert(item) if key in META_FIELDS else item for key, item in metadata.items()
    }
    return fields


def for_scan(repo, exposure):
    """검사 코드만 실제 SaaS·클라우드 좌표를 복원한다. 일반 위치는 조회하지 않는다."""
    if getattr(exposure, "source_type", None) in SOURCES and (
        any(protected(getattr(exposure, k, None)) for k in EXPOSURE_FIELDS)
        or any(protected((getattr(exposure, "metadata", None) or {}).get(k)) for k in META_FIELDS)
    ):
        return repo.original_coordinates(exposure)
    return exposure


def opened_model(repo, model, fields):
    """검사 권한을 다시 평가할 때 모델의 좌표를 메모리에서만 복원한다."""
    values = {field: getattr(model, field, None) for field in fields}
    if not any_references(values):
        return model
    return model.model_copy(update=repo.map_coordinates(model.connection_id, values, opening=True))


def opened_task(repo, task, connection_id):
    """임대를 확보한 실행기 안에서만 보호된 태스크 입력과 재개 지점을 연다."""
    fields = {key: task[key] for key in ("payload", "checkpoint", "start_key") if key in task}
    if not any_references(fields):
        return task
    return {**task, **repo.map_coordinates(connection_id, fields, opening=True)}


def any_references(value):
    if isinstance(value, dict):
        return any(protected(k) or any_references(v) for k, v in value.items())
    if isinstance(value, list):
        return any(any_references(v) for v in value)
    return protected(value)
