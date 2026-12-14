"""SaaS·클라우드 구현을 불러오지 않는 콘텐츠 소스 계약.

1. 소스별 작업·리소스·인스턴스 식별 규칙을 한곳에 선언한다.
2. 스키마와 판정 모델은 이 값만 읽고 SaaS·클라우드 실행 모듈에는 의존하지 않는다.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class SourceContract:
    """DB 식별자와 수집 범위의 고정 계약."""

    provider: str
    source_type: str
    job_kinds: tuple[str, ...]
    resource_types: tuple[str, ...]
    scope_kind: str
    instance_scoped: bool = False
    token_auth: bool = False
    revision_cache: bool = False
    content_addressed: bool = False


SOURCE_CONTRACTS = {
    "aws": SourceContract("aws", "s3", ("s3",), ("S3_BUCKET",), "object", revision_cache=True),
    "github": SourceContract("github", "github", ("github", "github-org"), ("GITHUB_REPOSITORY",),
                             "path", instance_scoped=True, token_auth=True,
                             revision_cache=True, content_addressed=True),
    "notion": SourceContract("notion", "notion", ("notion",), ("NOTION_PAGE", "NOTION_DATA_SOURCE"),
                             "page", token_auth=True),
    # GitLab 프로젝트 저장소(연결의 수집용 토큰). 리소스 ID는 프로젝트 숫자 ID, 위치는 GitLab 호스트로 나눈다
    "gitlab": SourceContract("gitlab", "gitlab", ("gitlab",), ("GITLAB_PROJECT",), "path", instance_scoped=True,
                             token_auth=True, revision_cache=True, content_addressed=True),
    # Subversion 저장소 하나(연결의 읽기 전용 계정). 리소스 ID는 저장소 루트 주소, 위치는 서버(scheme://host[:port])로 나눈다.
    # 캐시하지 않는다: 디렉터리를 지우고 다른 디렉터리를 그 이름으로 옮기면 같은 경로·같은 마지막 변경 판이 다른 내용이 된다
    "svn": SourceContract("svn", "svn", ("svn",), ("SVN_REPOSITORY",), "path", instance_scoped=True, token_auth=True),
    # S3 호환 저장소(MinIO·Ceph·오브젝트 스토리지 — 연결의 접근 키). 리소스 ID는 버킷 이름, 위치는 저장소 주소로 나눈다
    "s3_compatible": SourceContract("s3_compatible", "s3_compatible", ("s3_compatible",), ("S3_COMPATIBLE_BUCKET",),
                                    "object", instance_scoped=True, token_auth=True, revision_cache=True),
    # Jenkins 작업·폴더(연결의 사용자 + API 토큰). 리소스 ID는 Jenkins 전체 이름, 위치는 그 안의 작업 경로, 서버 주소로 나눈다.
    # 캐시한다: 끝난 빌드의 위치(빌드 번호가 든)는 내용이 바뀌지 않고, 산출물 판은 Jenkins 지문(MD5)이다
    "jenkins": SourceContract("jenkins", "jenkins", ("jenkins",), ("JENKINS_JOB",), "path", instance_scoped=True,
                              token_auth=True, revision_cache=True),
    # Microsoft Teams 팀(연결의 앱 등록 — 클라이언트 ID + 인증서). 리소스 ID는 팀 ID, 위치는 그 안의 채널·메시지, 테넌트로 나눈다
    "teams": SourceContract("teams", "teams", ("teams",), ("TEAMS_TEAM",), "path", instance_scoped=True, token_auth=True),
    # Gitea·Forgejo 저장소(연결의 접근 토큰). 리소스 ID는 "소유자/저장소", 위치는 서버 주소로 나눈다. 판은 git blob SHA
    "gitea": SourceContract("gitea", "gitea", ("gitea",), ("GITEA_REPOSITORY",), "path", instance_scoped=True,
                            token_auth=True, revision_cache=True, content_addressed=True),
    # Bitbucket Cloud·Data Center 저장소(연결의 읽기 토큰). 리소스 ID는 "워크스페이스/저장소"·"프로젝트 키/저장소", 위치는 서버 주소로
    # 나눈다. 판은 git blob SHA(나열이 주지 않으면 읽은 내용으로)
    "bitbucket": SourceContract("bitbucket", "bitbucket", ("bitbucket",), ("BITBUCKET_REPOSITORY",), "path",
                                instance_scoped=True, token_auth=True, revision_cache=True, content_addressed=True),
    # EC2 서버 안 파일(AWS 계정 연결에서 따로 켜는 서버 검사 — Systems Manager로 고정 읽기 문서를 돌린다). 리소스 ID는
    # "<계정>/<리전>", 위치는 "<인스턴스 ID>:<서버 안 경로>". 캐시하지 않는다(실행마다 서버에서 다시 읽는다)
    "ec2": SourceContract("ec2", "ec2", ("ec2",), ("EC2_SERVERS",), "path"),
}
SOURCE_TYPES = [contract.source_type for contract in SOURCE_CONTRACTS.values()]
CONTENT_SCAN_KINDS = tuple(kind for contract in SOURCE_CONTRACTS.values() for kind in contract.job_kinds) + ("scope", "inline")
# 승인한 범위로만 읽는 원천(S3 버킷만 빼고 모두)의 옛 작업 종류: 작업자는 범위 없이 들어온 작업을 거절하고, API의 지금 검사도
# 이 종류는 받지 않는다(받으면 작업이 늘 실패로 끝난다)
SCOPE_ONLY_JOB_KINDS = tuple(kind for c in SOURCE_CONTRACTS.values() if c.provider != "aws" for kind in c.job_kinds)
# 연결·lane마다 실행 중인 콘텐츠 실행을 하나로 막는 DB 색인(store.schema의 ONE_ACTIVE_CONTENT_SCAN)의 작업 종류. 색인 조건은 DB 구조라
# 새 설치와 업그레이드한 설치가 같도록 고정한다(바꾸려면 db-upgrade 단계를 더한다). 한계: 범위 없는 옛 작업을 늘 거절하는 원천(gitlab·svn —
# 실제 검사는 scope로 돈다)의 작업 종류는 넣지 않는다. 저장소 claim의 직렬화는 그대로 CONTENT_SCAN_KINDS 전체로 한다
INDEXED_SCAN_KINDS = ("s3", "github", "github-org", "notion", "scope", "inline")
INSTANCE_SOURCES = tuple(c.source_type for c in SOURCE_CONTRACTS.values() if c.instance_scoped)
CACHED_SOURCES = tuple(c.source_type for c in SOURCE_CONTRACTS.values() if c.revision_cache)
CONTENT_ADDRESSED_SOURCES = tuple(c.source_type for c in SOURCE_CONTRACTS.values() if c.content_addressed)
TOKEN_KINDS = tuple(kind for c in SOURCE_CONTRACTS.values() if c.token_auth for kind in c.job_kinds) + ("scope", "catalog-refresh")
PROVIDER_FAMILIES = {c.provider: c.provider for c in SOURCE_CONTRACTS.values()}
RESOURCE_SOURCE = {c.resource_types[0]: c.source_type for c in SOURCE_CONTRACTS.values()}
# 객체 저장소 버킷: 나열 커서로 이어 읽고, 끝까지 나열한 실행이 사라진 키를 확인한다. AWS 계정·세션·인벤토리 보고서는 S3_BUCKET만
S3_LIKE_RESOURCE_TYPES = ("S3_BUCKET", "S3_COMPATIBLE_BUCKET")
S3_LIKE_SOURCES = tuple(RESOURCE_SOURCE[kind] for kind in S3_LIKE_RESOURCE_TYPES)
_EXACT_FIELD = {"object": "exact_keys", "path": "exact_paths", "page": "exact_page_ids"}
EXACT_FIELDS = {kind: _EXACT_FIELD[c.scope_kind] for c in SOURCE_CONTRACTS.values() for kind in c.resource_types}


def exposure_resource_id(exposure) -> str:
    """
    노출이 놓인 리소스의 SaaS·클라우드 ID(범위 root의 provider_resource_id와 같은 값) — 노출 행의 신원·루트 맞추기·다시 검사가 쓴다

    GitLab은 리소스 이름이 '<그룹>/<프로젝트>' 경로라(이름을 바꾸면 달라진다) 메타데이터의 프로젝트 번호다. 번호를 남기기 전의 행은
    리소스 이름이 곧 번호다. 그 밖의 소스는 리소스 이름 그대로다.

    Args:
        exposure: 노출 (dict 또는 Exposure)

    Returns:
        str: 리소스 ID
    """
    get = exposure.get if hasattr(exposure, "get") else lambda key: getattr(exposure, key, None)
    project = (get("metadata") or {}).get("project_id")
    return str(project) if get("source_type") == "gitlab" and project else get("resource_name")
