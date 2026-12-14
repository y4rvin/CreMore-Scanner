"""
발견 상세의 근거 (대시보드 계약), 저장된 스캔 근거로만 만든다

1. ``source_location``: 자격증명이 있는 곳과, 보는 사람 자신의 SaaS·클라우드 권한으로 정확한 원본을 여는 링크(S3 콘솔 객체,
   스캔한 커밋·줄의 GitHub·GitLab blob, Notion 페이지). 링크는 저장된 좌표로만 만들고 SaaS·클라우드가 준 글로는 만들지 않는다
2. ``detection_details``: 스캔이 기록한 검증 사실과 설명할 수 있는 위험 등급(정책, 조건마다 판정, 적용된 규칙)
3. ``credential_metadata``: 신원·만료·범위·관찰된 사용·잠재 접근, 각각 어디서 언제 관측했는지와 함께
4. ``merged_locations``: 겹치는 연결(계정과 그 저장소 하나)이 같은 곳을 찾았으면 실제 위치마다 한 항목
5. ``exposure_path``: 노출된 자격증명 하나가 지나는 여섯 단계의 관측

여기서는 SaaS·클라우드를 부르지 않는다.
"""

from __future__ import annotations

import logging

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

import datetime as _dt
import json as _json
import re
from dataclasses import replace
from urllib.parse import quote, urlencode

from cremore.config import AWS_S3_CONSOLE_OBJECT_URL, NOTION_WEB_URL
from cremore.engine.detection.custom_rule_engine import AUTO as CUSTOM_AUTO
from cremore.engine.risk import risk_score_engine as risk_model
from cremore.engine.risk.verification_record_engine import latest_verification
from cremore.engine.slack.presentation_engine import exposure_view as slack_exposure_view
from cremore.engine.store.scan_state_engine import SEVERITY_RANK, exposure_location
from cremore.service.usage_source_service import owner_usage_snapshot

_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_REPO = re.compile(r"^[\w.-]+/[\w.-]+$")
# 자체 운영 Git 저장소 이름(Bitbucket Data Center 개인 저장소는 "~사용자/저장소")
_GIT_HOST_REPO = re.compile(r"^~?[\w.-]+/[\w.-]+$")
# GitLab 프로젝트의 네임스페이스 경로(그룹·하위 그룹/프로젝트, '.'·'..' 칸 없음)
_GITLAB_PROJECT = re.compile(r"(?!(?:.*/)?\.\.?(?:/|$))[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_PAGE = re.compile(r"^[0-9a-f]{32}$")
_REGION = re.compile(r"^[a-z]{2,4}(?:-[a-z]+)+-\d$")
_PROVIDER = {"s3": "aws", "aws": "aws", "github": "github", "notion": "notion", "svn": "svn"}
_GITHUB_VARIANTS = {"ghp_": "github.pat.classic", "github_pat_": "github.pat.fine_grained",
                    "ghs_": "github.app.installation_token", "ghu_": "github.app.user_access_token",
                    "gho_": "github.oauth.access_token", "ghr_": "github.refresh_token"}


def _iso(value) -> str | None:
    """시간대가 있는 ISO 문자열 (datetime이 아니면 None)"""
    if not isinstance(value, _dt.datetime):
        return None
    return (value if value.tzinfo else value.replace(tzinfo=_dt.UTC)).isoformat()


def _utc(value) -> _dt.datetime:
    """비교용 UTC datetime (datetime이 아니면 가장 이른 시각)"""
    if not isinstance(value, _dt.datetime):
        return _dt.datetime.min.replace(tzinfo=_dt.UTC)
    return value if value.tzinfo else value.replace(tzinfo=_dt.UTC)


def merged_locations(exposures) -> list[tuple]:
    """
    실제 위치마다 (대표 노출, 행 목록), 처음 본 순서대로

    행은 연결마다 남겨 연결이 저마다 자기 제거를 추적하게 한다. 위치를 대표하는 것은 지금 내용 행의 가장 최근 관측(보였거나
    지워진)이다. 지금 내용에서 지워졌어도 이력(예전 커밋·버전)에 열린 행이 남았으면 그 이력 행이 대표다(아직 노출이다).

    Args:
        exposures: 노출 목록

    Returns:
        list[tuple]: (대표 노출, 같은 위치의 노출 행들)
    """
    def recent(e):
        return max(_utc(e.last_seen_at), _utc(getattr(e, "removed_at", None)))

    groups: dict[tuple, list] = {}
    for e in exposures:
        groups.setdefault(exposure_location(e), []).append(e)
    out = []
    for rows in groups.values():
        current = [e for e in rows if not _history(e)]
        open_history = [e for e in rows if _history(e) and e.status != "REMOVED"]
        representative = max(current or rows, key=recent)
        if representative.status == "REMOVED" and open_history and not removal_pending(representative, rows):
            representative = max(open_history, key=recent)
        out.append((representative, rows))
    return out


def _numbered(exposure) -> bool:
    """GitLab 위치 이름을 경로로 바꾸기 전에 저장된 행(이름이 프로젝트 번호, 메타데이터에 번호 없음)"""
    return (exposure.source_type == "gitlab" and exposure.source_connection_id is not None
            and not (exposure.metadata or {}).get("project_id") and str(exposure.resource_name or "").isdecimal())


def gitlab_paths(repo, groups) -> list[list]:
    """
    GitLab 위치 이름을 경로로 바꾸기 전에 저장된 행을 보일 때 '<그룹>/<프로젝트>'로 (저장된 행은 그대로 — 다시 관측하면 같은 행의
    이름이 바뀐다. 다시 읽지 않는 이력 행은 번호로 남는다)

    경로는 같은 연결·같은 프로젝트 번호를 남긴 다른 노출 행의 이름, 없으면 그 연결 카탈로그의 프로젝트 이름(서버 주소는 카탈로그의
    웹 주소에서 이름을 뗀 것)이다. 둘 다 없으면 번호 그대로다. 바꾼 행은 메타데이터에 번호와 서버 주소를 더해 원본 링크
    (source_location)도 그 경로로 만들어진다

    Args:
        repo: Repository
        groups: 노출 목록들 (발견마다 하나)

    Returns:
        list[list]: 같은 모양의 노출 목록들
    """
    from cremore.engine.scanning.resource_model import resource_id
    from cremore.engine.store.catalog_store import CatalogStore

    old = {(e.source_connection_id, e.resource_name) for rows in groups for e in rows if _numbered(e)}
    if not old:
        return [list(rows) for rows in groups]
    paths = {key: found for key, found in repo.gitlab_project_names(old).items() if _GITLAB_PROJECT.fullmatch(found[0])}
    for cid in {cid for cid, project in old if (cid, project) not in paths}:
        wanted = {resource_id("source", cid, "GITLAB_PROJECT", project): project
                  for c, project in old if c == cid and (c, project) not in paths}
        catalog = CatalogStore(repo).selected("source", cid, list(wanted))
        for item in catalog.items if catalog else ():
            name, web = str(item.get("display_name") or ""), str(item.get("canonical_reference") or "")
            if item.get("id") in wanted and _GITLAB_PROJECT.fullmatch(name):
                paths[(cid, wanted[item["id"]])] = (name, web.removesuffix("/" + name) if web.endswith("/" + name) else None)

    def shown(e):
        name, server = paths.get((e.source_connection_id, e.resource_name), (None, None)) if _numbered(e) else (None, None)
        if not name:
            return e
        meta = {**(e.metadata or {}), "project_id": e.resource_name}
        if server and not meta.get("server_url"):
            meta["server_url"] = server
        return e.model_copy(update={"resource_name": name, "metadata": meta})

    return [[shown(e) for e in rows] for rows in groups]


def location_count(exposures) -> int:
    """
    지금 남은 서로 다른 위치 수(merged_locations의 대표가 지워지지 않은 위치) — 목록·상세·다시 평가·스캔이 같은 식으로 센다

    Args:
        exposures: 자격증명의 노출 행 전부

    Returns:
        int: 위치 수
    """
    return sum(e.status != "REMOVED" for e, _ in merged_locations(exposures))


def _history(exposure) -> bool:
    return bool((exposure.metadata or {}).get("history"))


def removal_pending(representative, rows) -> bool:
    """
    대표 관측은 제거인데 다른 연결의 같은 종류(지금 내용·이력) 관측이 아직 열려 있는지 (최근 제거가 다른 연결의 열린
    관측을 끝내지 않는다)

    Args:
        representative: merged_locations의 대표 노출
        rows: 같은 위치의 노출 행들

    Returns:
        bool: 제거가 아직 모든 연결에서 확인되지 않았으면 True
    """
    return representative.status == "REMOVED" and any(
        row.status != "REMOVED" for row in rows if _history(row) == _history(representative))


def history_presence(representative, rows) -> dict | None:
    """
    위치의 값이 이력(예전 커밋·버전)에도 남았는지 화면에 알릴 근거

    Args:
        representative: merged_locations의 대표 노출
        rows: 같은 위치의 노출 행들

    Returns:
        dict | None: {"kind": commit·version, "current": open(지금 내용에도 있음)·removed(지금 내용에서는 지움)·none
        (이력에서만 봄), "branch"?: 기본 브랜치가 아닌 브랜치의 지금 head에 그대로 있던 값이면 그 브랜치 이름(가린 이름이면 "")},
        열린 이력 행이 없으면 None
    """
    from cremore.engine.detection.coordinate_engine import protected

    history = [row for row in rows if _history(row) and row.status != "REMOVED"]
    if not history:
        return None
    current = [row for row in rows if not _history(row)]
    state = ("open" if any(row.status != "REMOVED" for row in current) else "removed") if current else "none"
    branch = next((name for row in history if isinstance(name := (row.metadata or {}).get("history_branch"), str) and name), None)
    return {"kind": str(history[0].metadata.get("history")), "current": state,
            **({"branch": "" if protected(branch) else branch} if branch else {})}


# --- 원본 위치 ---------------------------------------------------------------------

TEAMS_WEB_URL = "https://teams.microsoft.com"
_TEAMS_ID = re.compile(r"[A-Za-z0-9:@._-]{1,200}")
_TEAMS_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_EC2_ARN = re.compile(r"arn:aws(?:-cn|-us-gov)?:ec2:(?P<region>[a-z]{2}(?:-gov)?-[a-z]+-\d):\d{12}:instance/(?P<instance>i-[0-9a-f]{8,17})")


def _teams_message(exposure, meta) -> str:
    """
    Teams 채널 메시지 주소 — 위치 <채널 ID>/<스레드 ID>[/<답글 ID>][#attachment/…], 자원은 팀 ID, 테넌트는 source_instance

    Graph chatMessage.webUrl과 같은 꼴: https://teams.microsoft.com/l/message/<채널>/<메시지>?tenantId=…&groupId=…&parentMessageId=…
    (https://learn.microsoft.com/en-us/graph/api/resources/chatmessage). 모양이 틀리면 ""
    """
    parts = str(exposure.location or "").split("#", 1)[0].split("/")
    team, tenant = str(exposure.resource_name or ""), str(meta.get("source_instance") or "")
    if len(parts) not in (2, 3) or not all(_TEAMS_ID.fullmatch(p) for p in parts) or not _TEAMS_GUID.fullmatch(team) \
            or not _TEAMS_GUID.fullmatch(tenant):
        return ""
    channel, root, message = parts[0], parts[1], parts[-1]
    query = urlencode({"tenantId": tenant, "groupId": team, "parentMessageId": root})
    return f"{TEAMS_WEB_URL}/l/message/{quote(channel, safe='')}/{quote(message, safe='')}?{query}"



def source_location(exposure) -> dict:
    """
    노출 위치와 원본을 여는 링크 (저장된 좌표로만 만든다)

    Args:
        exposure: 노출

    Returns:
        dict: SaaS·클라우드·좌표 근거·줄·판과 original_link (AVAILABLE·CURRENT_ONLY·UNAVAILABLE, 보는 사람의 SaaS·클라우드 권한 필요)
    """
    meta = exposure.metadata or {}
    provider = _PROVIDER.get(exposure.source_type, exposure.source_type)
    decoded = bool(meta.get("decoder_type"))
    line = exposure.line_number if isinstance(exposure.line_number, int) and exposure.line_number > 0 else None
    out = {
        "source_provider": provider,
        "coordinate_basis": "EXACT_ORIGINAL" if line and not decoded else "EXTRACTED_TEXT" if decoded else "UNCONFIRMED",
        "context_status": "REDACTED_LINE_ONLY",
        **({"line_start": line, "line_end": line} if line and not decoded else {}),
        **({"extracted_line_start": meta.get("decoded_line_number")} if decoded and meta.get("decoded_line_number") else {}),
    }
    link = {"status": "UNAVAILABLE", "requires_source_auth": True, "historical_content": False}
    from cremore.engine.detection.coordinate_engine import EXPOSURE_FIELDS, META_FIELDS, protected

    if any(protected(getattr(exposure, field, None)) for field in EXPOSURE_FIELDS) or any(protected(meta.get(k)) for k in META_FIELDS):
        link["reason_code"] = "SOURCE_COORDINATES_NOT_RECORDED"
    elif provider == "aws" and _BUCKET.fullmatch(exposure.resource_name or "") and exposure.location:
        query = {"prefix": exposure.location}
        if _REGION.fullmatch(str(meta.get("region") or "")):
            query["region"] = meta["region"]
        # 예전 버전에서 본 행(history)은 판 표지 대신 마지막으로 본 버전 ID를 연다
        from cremore.engine.store.scan_state_engine import exposure_version

        version = exposure_version(exposure)
        if version:
            query["versionId"] = version
            out.update(revision=version, revision_kind="S3_VERSION_ID")
        link.update(status="AVAILABLE" if version else "CURRENT_ONLY",
                    historical_content=bool(version),
                    url=f"{AWS_S3_CONSOLE_OBJECT_URL}/{exposure.resource_name}?{urlencode(query)}")
    elif provider == "github" and _REPO.fullmatch(exposure.resource_name or "") and exposure.location:
        from cremore.engine.github.host_engine import api_base as _api_base
        from cremore.engine.github.host_engine import web_base as _web_base
        host = meta.get("github_host") or ""
        sha = str(meta.get("commit_sha") or "").lower()
        # Actions 실행 로그(/actions/runs/<실행 ID>/<로그 파일>)는 그 실행 화면 — 보관 기간이 지나면 로그가 지워진다
        run = re.fullmatch(r"/actions/runs/(\d+)/.+", exposure.location)
        # 산출물(/actions/artifacts/<ID>/<이름>)은 수집기가 남긴 실행 ID의 실행 화면(산출물 목록이 그 화면에 있다)
        artifact_run = str(meta.get("actions_run_id") or "") if re.fullmatch(r"/actions/artifacts/\d+/.+", exposure.location) else ""
        if run or artifact_run.isdecimal():
            out["provider_instance_id"] = _api_base(host)
            link.update(status="CURRENT_ONLY",
                        url=f"{_web_base(host)}/{exposure.resource_name}/actions/runs/{run[1] if run else artifact_run}")
        elif _SHA.fullmatch(sha):
            anchor = f"#L{line}" if line and not decoded else ""
            out.update(revision=sha, revision_kind="COMMIT_SHA", provider_instance_id=_api_base(host))
            link.update(status="AVAILABLE", historical_content=True,
                        url=f"{_web_base(host)}/{exposure.resource_name}/blob/{sha}/{quote(exposure.location)}{anchor}")
        else:
            link["reason_code"] = "COMMIT_NOT_RECORDED"
    elif provider == "gitlab" and _GITLAB_PROJECT.fullmatch(exposure.resource_name or "") and exposure.location:
        # 웹으로 여는 것은 https 서버뿐이다(서버 주소의 포트·하위 경로 그대로): 저장소 파일은 그 커밋의 파일·줄, 프로젝트 스니펫·위키
        # 쪽은 지금 내용
        sha, instance = str(meta.get("commit_sha") or "").lower(), str(meta.get("source_instance") or "")
        server, project = str(meta.get("server_url") or ""), exposure.resource_name
        kind, _, rest = exposure.location.removeprefix("/-/").partition("/") if exposure.location.startswith("/-/") else ("", "", "")
        if instance and server == f"http://{instance}":
            link["reason_code"] = "SOURCE_LINK_NOT_WEB"
        elif not instance or server != f"https://{instance}":
            link["reason_code"] = "SOURCE_COORDINATES_NOT_RECORDED"
        elif kind == "snippets" and rest.partition("/")[0].isdecimal():
            out["provider_instance_id"] = server
            link.update(status="CURRENT_ONLY", url=f"{server}/{project}/-/snippets/{rest.partition('/')[0]}")
        elif kind == "wikis" and rest and not any(part in ("", ".", "..") for part in rest.split("/")):
            out["provider_instance_id"] = server
            link.update(status="CURRENT_ONLY", url=f"{server}/{project}/-/wikis/{quote(rest)}")
        elif kind:
            link["reason_code"] = "SOURCE_COORDINATES_NOT_RECORDED"
        elif _SHA.fullmatch(sha):
            anchor = f"#L{line}" if line and not decoded else ""
            out.update(revision=sha, revision_kind="COMMIT_SHA", provider_instance_id=server)
            link.update(status="AVAILABLE", historical_content=True,
                        url=f"{server}/{project}/-/blob/{sha}/{quote(exposure.location)}{anchor}")
        else:
            link["reason_code"] = "COMMIT_NOT_RECORDED"
    elif provider == "svn" and exposure.resource_name and exposure.location:
        # 웹으로 여는 것은 https 저장소뿐이다(mod_dav_svn이 ?p=<판>으로 그 판의 파일을 준다)
        revision = str(meta.get("revision") or "")
        if not exposure.resource_name.startswith("https://"):
            link["reason_code"] = "SOURCE_LINK_NOT_WEB"
        elif revision.isdecimal():
            out.update(revision=revision, revision_kind="SVN_REVISION", provider_instance_id=str(meta.get("source_instance") or ""))
            # svn:externals로 읽은 파일은 외부 저장소의 그 파일을 연다(위치는 포함한 저장소 안의 가상 경로다)
            external = str(meta.get("external_url") or "")
            source = (quote(external, safe=":/") if external.startswith("https://")
                      else f"{quote(exposure.resource_name, safe=':/')}/{quote(exposure.location)}")
            link.update(status="AVAILABLE", historical_content=True, url=f"{source}?p={revision}")
        else:
            link["reason_code"] = "SOURCE_COORDINATES_NOT_RECORDED"
    elif provider in ("gitea", "bitbucket") and _GIT_HOST_REPO.fullmatch(exposure.resource_name or "") and exposure.location:
        # 웹으로 여는 것은 https 서버뿐이다(그 커밋의 파일 화면)
        from cremore.engine.source.source_registry_engine import BY_SOURCE

        web_link = BY_SOURCE[provider].web_link

        sha, instance = str(meta.get("commit_sha") or "").lower(), str(meta.get("source_instance") or "")
        if not instance.startswith("https://"):
            link["reason_code"] = "SOURCE_LINK_NOT_WEB"
        elif _SHA.fullmatch(sha):
            out.update(revision=sha, revision_kind="COMMIT_SHA", provider_instance_id=instance)
            link.update(status="AVAILABLE", historical_content=True,
                        url=web_link(instance, exposure.resource_name, sha, exposure.location, line if not decoded else None))
        else:
            link["reason_code"] = "COMMIT_NOT_RECORDED"
    elif provider == "jenkins" and exposure.resource_name and exposure.location:
        # 웹으로 여는 것은 https 서버뿐이다: 빌드 로그·매개변수·산출물은 그 빌드의 화면(BUILD_URL 아래 console·parameters/·
        # artifact/<경로>), 작업 설정은 그 작업의 config.xml(지금 내용)
        from cremore.engine.jenkins.call_engine import job_url

        instance, server = str(meta.get("source_instance") or ""), str(meta.get("server_url") or "")
        parts = exposure.location.split("/")
        at = next((i for i in range(len(parts) - 2) if parts[i].isdecimal() and parts[i + 1] == "artifact"), None)
        if at is not None:
            job, tail = parts[:at], f"{parts[at]}/artifact/" + "/".join(quote(p, safe="") for p in parts[at + 2:])
        elif parts[-1] == "config.xml":
            job, tail = parts[:-1], "config.xml"
        elif len(parts) >= 2 and parts[-2].isdecimal() and parts[-1] in ("console", "parameters"):
            job, tail = parts[:-2], f"{parts[-2]}/{parts[-1]}" + ("/" if parts[-1] == "parameters" else "")
        else:
            job, tail = None, ""
        names = [*exposure.resource_name.split("/"), *(job or [])]
        if server == f"http://{instance}":
            link["reason_code"] = "SOURCE_LINK_NOT_WEB"
        elif not instance or server != f"https://{instance}" or job is None or not all(names) or any(n in (".", "..") for n in names):
            link["reason_code"] = "SOURCE_COORDINATES_NOT_RECORDED"
        else:
            out["provider_instance_id"] = server
            link.update(status="CURRENT_ONLY" if tail == "config.xml" else "AVAILABLE", historical_content=tail != "config.xml",
                        url=f"{server}/{job_url(names)}{tail}")
    elif provider == "teams" and (teams := _teams_message(exposure, meta)):
        # Graph chatMessage.webUrl과 같은 꼴의 메시지 주소(채널·메시지·팀·테넌트 ID) — 지금 내용
        out["provider_instance_id"] = TEAMS_WEB_URL
        link.update(status="CURRENT_ONLY", url=teams)
    elif provider == "ec2" and (instance := _EC2_ARN.fullmatch(str(getattr(exposure, "resource_arn", "") or ""))):
        # 서버 검사: 파일을 웹으로 열 수 없어 그 인스턴스의 EC2 콘솔 화면
        region, iid = instance["region"], instance["instance"]
        link.update(status="CURRENT_ONLY",
                    url=f"https://{region}.console.aws.amazon.com/ec2/home?region={region}#InstanceDetails:instanceId={iid}")
    elif provider == "notion" and _PAGE.fullmatch(str(meta.get("page_id") or "")):
        out["page_id"] = meta["page_id"]
        link.update(status="CURRENT_ONLY", url=f"{NOTION_WEB_URL}/{meta['page_id']}")
    elif provider == "slack" and (slack := slack_exposure_view(exposure)):
        out["coordinate_basis"] = "EXACT_ORIGINAL"
        link.update(status="CURRENT_ONLY", url=slack["message_url"])
    else:
        link["reason_code"] = "SOURCE_COORDINATES_NOT_RECORDED"
    out["original_link"] = link
    return out


# --- 탐지 상세 -------------------------------------------------------------------------


KNOWN_PUBLICNESS = frozenset({"public", "public_inherited", "internal"})


def stored_assessment(exposure, cred, occurrences=None, *, verification, criteria) -> tuple:
    """
    저장된 근거로 노출 하나를 매김 — 다시 평가(저장 심각도)와 목록·상세(보기)가 같은 규칙을 쓴다

    1. 저장된 위험 사실을 읽지 못하거나 자격증명 신원이 다르면 매기지 않는다(저장된 심각도, MISSING_RISK_EVIDENCE)
    2. 지금 근거와 지금 기준으로 매긴다. 저장된 심각도는 보지 않는다 — 기준을 바꿨다 되돌리면 등급도 돌아오고, 만료·무효가
       된 키는 보통 이하로 내려온다
    3. 위험 사실과 노출 메타데이터가 같은 공개 범위로 확인되지 않으면(어느 쪽이든 모르거나 둘이 다르면) 다시 검사 사유
       MISSING_PUBLICNESS, 권한 평가가 키 주인의 AWS 계정에서 돌았다는 것이 증명되지 않았으면 PRIVILEGE_ACCOUNT_UNVERIFIED
       (다시 검사가 필요하다 — 매긴 등급에서는 그 권한 근거를 뺀다)
    4. 더 나쁘게 읽는 근거를 차례로 얹는다 — 관측끼리 공개 범위가 다르면 메타데이터의 공개 범위, 그다음 증명되지 않은 권한
       근거. 얹은 판독의 등급이 낮아지면 얹지 않는다. 등급을 실제로 올린 마지막 근거를 까닭으로 남긴다(MISSING_PUBLICNESS·
       PRIVILEGE_ACCOUNT_UNVERIFIED — 다시 검사 사유와 다를 수 있다). 모두 지금 상태로 매기므로 거절·만료 키는 이때도
       비활성화/인증 실패 규칙을 따른다

    Args:
        exposure: 노출(저장된 위험 사실·심각도)
        cred: 자격증명(없으면 신원·계정 대조를 하지 않고 권한 근거를 증명되지 않은 것으로 본다)
        occurrences: 지금의 서로 다른 위치 수(없으면 저장된 값)
        verification: latest_verification 결과
        criteria: 회사의 위험도 기준(risk_criteria_store.criteria)

    Returns:
        tuple: (Result 또는 None, 다시 검사가 필요한 사유 코드 또는 "", 더 높은 판독을 적용한 까닭 또는 "", 적용 심각도)
    """
    meta = exposure.metadata or {}
    try:
        facts = verification.apply(risk_model.facts_from_snapshot(meta["risk_facts"]), credential=cred)
        if cred is not None and (facts.provider != (cred.provider or "") or facts.credential_type != cred.credential_type):
            raise ValueError("identity differs")
        # 조직 내부(조직에 로그인한 누구나 보는 위치)는 수집기가 남긴 지금 공개 범위로 본다(이 칸 전에 저장한 사실도)
        organization = str(meta.get("visibility") or "").lower() in risk_model.ORGANIZATION_VISIBILITY
        facts = replace(facts, exposure=replace(facts.exposure, organization=organization))
        if occurrences is not None:  # 다시 매길 때 세는 것처럼 지금의 서로 다른 위치 수
            facts = replace(facts, exposure=replace(facts.exposure, occurrences=occurrences))
        privilege = facts.verification.aws_privilege
        unproven = privilege is not None and privilege.evaluated and (
            cred is None or privilege.account_id != _owner_account(cred))
        bare = replace(facts, verification=replace(facts.verification, aws_privilege=None)) if unproven else facts
        level, seen = bare.exposure.level, meta.get("exposure")
        reason = "" if level in KNOWN_PUBLICNESS and level == seen else "MISSING_PUBLICNESS"
        steps = [("MISSING_PUBLICNESS", lambda f: replace(f, exposure=replace(f.exposure, level=seen)))] \
            if seen in KNOWN_PUBLICNESS and seen != level else []
        if unproven:
            reason = reason or "PRIVILEGE_ACCOUNT_UNVERIFIED"
            steps.append(("PRIVILEGE_ACCOUNT_UNVERIFIED",
                          lambda f: replace(f, verification=replace(f.verification, aws_privilege=privilege))))
        fingerprint = cred.fingerprint if cred else ""
        result = best = risk_model.assess(bare, fingerprint, criteria)
        hold, current = "", bare
        for code, step in steps:
            reading = risk_model.assess(candidate := step(current), fingerprint, criteria)
            if SEVERITY_RANK[reading.level] >= SEVERITY_RANK[best.level]:
                hold = code if SEVERITY_RANK[reading.level] > SEVERITY_RANK[best.level] else hold
                current, best = candidate, reading
        severity = best.level
    except (KeyError, TypeError, ValueError, AttributeError):
        logger.debug("stored_assessment: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None, "MISSING_RISK_EVIDENCE", "", exposure.severity
    return result, reason, hold, severity


def _owner_account(credential) -> str | None:
    """자격증명 주체 ARN의 AWS 계정 (없으면 None)"""
    from cremore.engine.aws.account_session_engine import account_of_arn

    return account_of_arn(credential.principal_arn)


def risk(exposure, cred, occurrences=None, *, verification=None, criteria) -> dict:
    """
    노출의 위험 등급과 근거 (사용자 탐지 규칙은 그 규칙의 심각도, 저장된 위험 사실이 없으면 legacy)

    Args:
        exposure: 위험 사실과 현재 심각도를 가진 노출.
        cred: 검증 상태와 지문을 적용할 자격증명. 없으면 노출의 사실만 사용한다.
        occurrences: 노출 횟수의 보정값. 값이 있으면 저장된 횟수를 대신한다.
        verification: 적용할 검증 결과. 없으면 이 노출과 자격증명의 최신 검증을 찾는다.
        criteria: 회사의 위험도 기준(risk_criteria_store.criteria — 빼먹으면 회사 설정을 모른 채 매기므로 꼭 넘긴다)

    Returns:
        dict: 적용 심각도와 판단 근거. 위험 사실이 유효하면 등급·적용된 조건 규칙 번호(risk_rule, 점수·기본 등급이면 0)와
            그 규칙의 등급(risk_rule_level)·어떻게 정해졌는지(risk_basis)·총점(risk_score)·요소 점수(risk_scores)·총점의
            등급(risk_score_level)·신뢰도·정책·요소별 판정(risk_evidence[{condition, choice, reason}] — 권한 이름으로 정한 권한 범위는
            scopes·scopes_basis도)·쓴 기준(risk_criteria)을 포함하고, 기준이
            기본과 다르면 기본 기준이었다면의 등급(risk_default_level)도, 매긴 등급보다 높은 판독을 적용하면 그 판독의
            까닭(risk_hold — 관측끼리 어긋난 공개 범위 MISSING_PUBLICNESS, 증명되지 않은 권한 PRIVILEGE_ACCOUNT_UNVERIFIED).
            사용자 탐지 규칙이나 이전 형식이면 해당 심각도와 severity_basis
    """
    meta = exposure.metadata or {}
    if str(meta.get("catalog_id") or "").startswith("custom-") and meta.get("rule_severity") != CUSTOM_AUTO:
        # 등급을 고정한 사용자 탐지 규칙(위험도 기준으로 정하는 규칙만 아래로)
        return {"severity_basis": "custom_rule", "effective_severity": exposure.severity}
    verification = verification or latest_verification([exposure], cred)
    result, _, hold, severity = stored_assessment(exposure, cred, occurrences, verification=verification, criteria=criteria)
    if result is None:
        return {"severity_basis": "legacy", "effective_severity": exposure.severity}
    return {
        **({"risk_hold": hold} if hold else {}),
        "risk_criteria": risk_model.criteria_value(result.criteria),
        **({"risk_default_level": result.default_level} if result.criteria != risk_model.DEFAULT_CRITERIA else {}),
        "risk_level": result.level,
        "risk_rule": result.rule,
        # 어떻게 정해졌는지: 조건 규칙(RULE)·점수(SCORE)·조건 규칙으로인데 맞는 규칙이 없어 기본 등급(DEFAULT)
        "risk_basis": result.basis,
        **({"risk_rule_level": result.rule_level} if result.rule_level else {}),
        "risk_score": result.score,
        "risk_scores": dict(result.scores),
        "risk_score_level": result.score_level,
        "risk_confidence": result.confidence,
        "risk_confidence_reasons": list(result.confidence_reasons),
        "risk_policy": result.policy_version,
        # 권한 이름으로 정한 권한 범위는 그 이름과 온 곳(찾은 키의 확인 응답·발급 목록의 더 넓은 권한)
        "risk_evidence": [{"condition": e.condition, "choice": e.choice, "reason": e.reason_code,
                           **({"scopes": list(e.scopes), "scopes_basis": "INVENTORY" if (verification.metadata or {}).get(
                               "verification_scopes_basis") == "INVENTORY" else "VERIFICATION"} if e.scopes else {})}
                          for e in result.evidence],
        "risk_missing_evidence": list(result.missing_evidence),
        "effective_severity": severity,
        "severity_basis": "risk_model",
    }


def detection_details(exposure, cred, occurrences=None, *, verification=None, criteria) -> dict:
    """
    스캔이 기록한 검증 사실과 위험 모델 판정

    Args:
        exposure: 노출
        cred: 자격증명
        occurrences: 지금의 서로 다른 위치 수 (없으면 저장된 값)
        verification: 이미 구한 latest_verification 결과 (없으면 여기서 구한다)
        criteria: 회사의 위험도 기준

    Returns:
        dict: 노출 정도·디코더·검증 상태, SaaS·클라우드가 돌려준 소유자·범위, 위험 등급과 근거 (빈 값은 뺀다)
    """
    meta = exposure.metadata or {}
    verification = verification or latest_verification([exposure], cred)
    out = {k: meta[k] for k in ("exposure", "decoder_type", "fp_signal", "public_client_key", "dummy_value") if meta.get(k)}
    # 형식 없는 ID·비밀번호 후보 룰(idpw-*)의 탐지만 상세에서 '의심(낮은 확신)'으로 알린다. SaaS·클라우드 문서 기반의 medium
    # 룰(aws-secret-access-key 등 36개)에는 붙이지 않는다(검증을 켜면 실제 결과가 우선).
    if str(meta.get("catalog_id") or "").startswith("idpw-") and meta.get("detection_confidence") not in (None, "", "high"):
        out["detection_confidence"] = meta["detection_confidence"]
    if meta.get("aws_session_material") in ("COMPLETE", "UNBOUND", "AMBIGUOUS"):
        out["aws_session_material"] = meta["aws_session_material"]
    meta = verification.metadata
    if verification.state not in ("not_attempted", "disabled"):
        if meta.get("verification_arn"):  # AWS STS GetCallerIdentity가 돌려준 주체
            out.update(verification_owner_name=meta["verification_arn"], verification_owner_id=meta.get("verification_user_id"),
                       verification_owner_kind="aws_iam_user" if ":user/" in meta["verification_arn"] else "aws_principal",
                       aws_account_id=meta.get("verification_account"))
        for key in ("owner_name", "owner_id", "owner_kind", "workspace", "context_owner_kind", "expires_at"):
            if meta.get(f"verification_{key}") and f"verification_{key}" not in out:
                out[f"verification_{key}"] = meta[f"verification_{key}"]
        if meta.get("verification_scopes"):
            out["verification_scopes"] = [s.strip() for s in str(meta["verification_scopes"]).split(",") if s.strip()]
    out.update(verification_state=verification.state, verification_checked_at=_iso(verification.checked_at),
               verification_reason=verification.reason)
    out.update(risk(exposure, cred, occurrences, verification=verification, criteria=criteria))
    return {k: v for k, v in out.items() if v not in (None, "")}


# --- 자격증명 메타데이터 ---------------------------------------------------------------


_PROBE_STATUS = {"ALLOWED", "DENIED", "UNREACHABLE"}


def _capabilities(raw) -> list[dict]:
    """저장된 권한 확인(capability probe) JSON을 크기가 제한된 안전한 목록으로 (최대 10개)"""
    if not isinstance(raw, str) or not raw:
        return []
    try:
        rows = _json.loads(raw)
    except ValueError:
        logger.debug("_capabilities: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return []
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        name, state = row.get("name"), row.get("status")
        if not isinstance(name, str) or len(name) > 64:
            continue
        entry = {"name": name, "status": state if state in _PROBE_STATUS or (isinstance(state, str) and state.startswith("HTTP_")) else "UNKNOWN"}
        if isinstance(row.get("count"), int) and not isinstance(row.get("count"), bool):
            entry["count"] = max(0, min(row["count"], 1000))
        out.append(entry)
        if len(out) >= 10:
            break
    return out


def _usage_complete(snapshot) -> bool:
    """사용 수집이 리전 발견부터 모든 리전까지 완전했는지"""
    return (snapshot.get("collection_status") == "COMPLETE"
            and snapshot.get("region_discovery_status", "COMPLETE") == "COMPLETE"
            and all(row.get("status") == "COMPLETE" for row in snapshot.get("coverage") or []))


def credential_metadata(cred, exposures, *, verification=None) -> dict:
    """
    자격증명의 신원·만료·범위·관찰된 사용·잠재 접근, 각각의 출처·관측 시각과 빈 칸의 이유(field_status)

    Args:
        cred: 자격증명
        exposures: 노출 목록
        verification: 이미 구한 latest_verification 결과 (없으면 여기서 구한다)

    Returns:
        dict: 메타데이터 (빈 값은 뺀다)
    """
    verification = verification or latest_verification(exposures, cred)
    meta = verification.metadata
    observed = _iso(verification.checked_at)
    verified = verification.state in ("verified", "restricted")
    # SaaS·클라우드가 자격증명에 대해 아무것도 확인해 주지 않았을 때 칸이 빈 이유
    unconfirmed = {"rejected": "NOT_RETURNED", "expired": "NOT_RETURNED", "indeterminate": "NOT_RETURNED",
                   "unsupported": "NOT_SUPPORTED"}.get(meta.get("verification_state"), "NOT_COLLECTED")
    provider = cred.provider or ""
    hint = cred.identifier_hint or ""
    status: dict[str, str] = {}
    out: dict = {"scopes": [], "limitations": [], "expiry_status": "UNKNOWN"}

    # 검증 때 SaaS·클라우드가 돌려준 신원
    if verified and (meta.get("verification_arn") or meta.get("verification_owner_name") or meta.get("verification_owner_id")):
        out.update(principal_source="PROVIDER_RESPONSE", principal_observed_at=observed)
        if meta.get("verification_arn"):
            out.update(principal_arn=meta["verification_arn"], principal_id=meta.get("verification_user_id"),
                       principal_kind="IAM_USER" if ":user/" in meta["verification_arn"] else "AWS_PRINCIPAL")
        else:
            out.update(principal_name=meta.get("verification_owner_name"), principal_id=meta.get("verification_owner_id"),
                       principal_kind=str(meta.get("verification_owner_kind") or "").upper() or None)
    else:
        status["principal_id"] = "NOT_RETURNED" if verification.state != "not_attempted" else "NOT_COLLECTED"

    # 만료
    if provider == "aws" and hint.startswith("AKIA"):
        status["expires_at"] = "NOT_APPLICABLE"
        out["expiry_status"] = "NO_PROVIDER_EXPIRY"
    elif verified and meta.get("verification_expires_at"):
        out["expires_at"] = {"at": meta["verification_expires_at"], "source": "PROVIDER_RESPONSE", "observed_at": observed}
        out["expiry_status"] = "EXPIRES"
    else:
        status["expires_at"] = "NOT_RETURNED" if verified else unconfirmed

    # SaaS·클라우드가 자격증명 자체에 대해 알려 주는 권한
    if verified and meta.get("verification_scopes"):
        out.update(scopes=[s.strip() for s in str(meta["verification_scopes"]).split(",") if s.strip()],
                   scope_source="PROVIDER_RESPONSE", scope_observed_at=observed)
    elif provider == "aws":
        status["scopes"] = "NOT_APPLICABLE"  # IAM 권한은 아래 정책 평가에서 온다
    elif verified:
        status["scopes"] = "NOT_EXPOSED_BY_PROVIDER"
    else:
        status["scopes"] = unconfirmed

    if provider == "github":
        out["credential_variant"] = next((v for p, v in _GITHUB_VARIANTS.items() if hint.startswith(p)), None)
    if meta.get("verification_host"):
        out["verification_host"] = meta["verification_host"]

    # 실제로 확인한 권한: 검증된 토큰 자신이 할 수 있었던 읽기 전용 호출
    # (권한 확인이 켜져 있고 SaaS·클라우드가 권한을 알려 주지 않을 때만)
    capabilities = _capabilities(meta.get("verification_capabilities"))
    if capabilities:
        out.update(capabilities=capabilities, capability_source="TOKEN_PROBE", capability_observed_at=observed)
    elif verified and not out.get("scopes"):
        from cremore.engine.detection.provider_verifier_engine import probed_services

        if provider in probed_services():
            status["capabilities"] = "NOT_PROBED"

    # AWS: 키 메타데이터·관찰된 사용·잠재 접근은 소유 계정에서 읽은 것만
    snapshot = owner_usage_snapshot(cred)
    if provider == "aws":
        if snapshot is not None:
            at = snapshot.get("collected_at")
            key = snapshot.get("access_key") or {}
            if key.get("created_at"):
                out["created_at"] = {"at": key["created_at"], "source": "IAM_ACCESS_KEYS", "observed_at": at}
            else:
                status["created_at"] = "NOT_RETURNED"
            if key.get("status"):
                out.update(provider_status=str(key["status"]).upper(), provider_status_observed_at=at)
            last = snapshot.get("last_used") or {}
            if last.get("status") == "AVAILABLE" and last.get("at") and last.get("observed_at"):
                out["last_used_at"] = {"at": last["at"], "source": "IAM_ACCESS_KEY_METADATA",
                                       "observed_at": last["observed_at"]}
                out.update(last_used_service=last.get("service"), last_used_region=last.get("region"))
            else:
                no_information = last.get("status") == "NO_INFORMATION" and last.get("observed_at")
                status["last_used_at"] = "NOT_OBSERVED" if no_information else "NOT_COLLECTED"
                reason = last.get("status") if last.get("status") in {
                    "NO_INFORMATION", "DENIED", "FAILED", "NOT_REQUESTED",
                } else "NOT_COLLECTED"
                out["limitations"].append("IAM_GET_ACCESS_KEY_LAST_USED_" + reason)
            uses = sorted(e.get("event_time") for e in snapshot.get("events") or []
                          if e.get("outcome") == "SUCCEEDED" and e.get("event_time"))
            if last_success := (snapshot.get("summary") or {}).get("last_success"):
                uses = [last_success]
            if uses:
                out["last_observed_use_at"] = {"at": uses[-1], "source": "CLOUDTRAIL_OBSERVED_USE", "observed_at": at}
            else:
                status["last_observed_use_at"] = "NOT_OBSERVED" if _usage_complete(snapshot) else "NOT_COLLECTED"
            from cremore.engine.aws.investigation.permission_evidence_engine import (
                permission_snapshot,
            )

            permissions = permission_snapshot(snapshot, cred.principal_arn)
            if permissions.get("potential_access"):
                out["potential_access"] = permissions["potential_access"]
            if permissions.get("identity_policies"):
                out["identity_policies"] = permissions["identity_policies"]
            else:
                status["identity_policies"] = "NOT_COLLECTED"
        else:
            for key in ("created_at", "last_used_at", "last_observed_use_at", "provider_status", "identity_policies"):
                status[key] = "NOT_COLLECTED"
            out["limitations"].append("OWNER_ACCOUNT_LOOKUP_NOT_COLLECTED")
    else:
        status.setdefault("created_at", "NOT_EXPOSED_BY_PROVIDER" if verified else unconfirmed)
        status.setdefault("last_used_at", "NOT_EXPOSED_BY_PROVIDER" if verified else unconfirmed)
        status.setdefault("provider_status", "NOT_COLLECTED")
    out["field_status"] = status
    return {k: v for k, v in out.items() if v not in (None, "")}


# --- 노출된 자격증명 하나가 지나는 길 -------------------------------------------------
#
# 공격자가 한 일을 추측한 것이 아니라 일어나는 순서대로의 관측 여섯 개다. 단계마다 네 상태 중 하나와 그 근거를 알린다.
# 이 설치가 모으지 않은 단계는 안전한 것처럼 읽히지 않게 모으지 않았다고 말한다. 어느 단계도 가능성(확률)이 아니다:
# 제품에는 그 근거가 없고, 그렇다고 하면 확인하지 않은 단계가 잰 것처럼 보이게 된다.
PATH_REVISION = "cremore-exposure-path-v1"
OBSERVED, NOT_OBSERVED, NOT_COLLECTED, UNDETERMINED = "OBSERVED", "NOT_OBSERVED", "NOT_COLLECTED", "UNDETERMINED"
_REACH_RANK = {"public": 3, "public_inherited": 2, "internal": 1}
_USABLE = {"verified": (OBSERVED, "VALID"), "restricted": (OBSERVED, "RESTRICTED"),
           "rejected": (OBSERVED, "REJECTED"), "expired": (OBSERVED, "EXPIRED"),
           "indeterminate": (UNDETERMINED, "INDETERMINATE"), "unsupported": (NOT_COLLECTED, "NOT_SUPPORTED"),
           "excluded": (NOT_COLLECTED, "VERIFICATION_EXCLUDED"),
           "disabled": (NOT_COLLECTED, "VERIFICATION_OFF"), "not_attempted": (NOT_COLLECTED, "NOT_ATTEMPTED")}


def _used_stage(cred, metadata, status) -> dict:
    """관찰된 사용 단계: AWS 키는 CloudTrail, GitHub 토큰은 조직 감사 로그"""

    from cremore.engine.aws.investigation.key_usage_engine import TECHNIQUES, classify_call

    recorded = status.get("last_observed_use_at")
    snapshot = owner_usage_snapshot(cred) if cred.provider == "aws" else None
    if snapshot is not None:
        events = [e for e in (snapshot.get("events") or []) if isinstance(e, dict)]
        counts: dict[str, int] = {}
        for event in events:
            if technique := classify_call(event.get("event_name")):
                counts[technique] = counts.get(technique, 0) + 1
        summary = snapshot.get("summary") or {}
        counts = summary.get("techniques", counts)
        total = summary.get("events", len(events))
        collection_status = snapshot.get("collection_status") or NOT_COLLECTED
        if collection_status == "COMPLETE" and not _usage_complete(snapshot):
            collection_status = "PARTIAL"
        if not total and collection_status != "COMPLETE":
            return {"stage": "USED", "state": NOT_COLLECTED, "source": "CLOUDTRAIL_OBSERVED_USE",
                    "events": 0, "denied_events": 0, "techniques": [],
                    "reason": collection_status, "collection_status": collection_status}
        return {"stage": "USED", "state": OBSERVED if total else NOT_OBSERVED, "source": "CLOUDTRAIL_OBSERVED_USE",
                "collection_status": collection_status,
                "events": total, "denied_events": summary.get("denied", sum(e.get("outcome") == "DENIED" for e in events)),
                "last_at": (metadata.get("last_observed_use_at") or {}).get("at"),
                "techniques": [{"technique_id": t, "technique_name": TECHNIQUES[t][0], "events": n}
                               for t, n in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]}
    audit = metadata.get("audit_evidence") or {}
    # 토큰 해시가 정확히 같을 때만 감사 로그 항목을 이 자격증명의 것으로 본다
    if audit.get("match_basis") == "EXACT_TOKEN_HASH" and audit.get("events"):
        return {"stage": "USED", "state": OBSERVED, "source": "GITHUB_ORG_AUDIT_LOG",
                "events": len(audit["events"]), "denied_events": 0, "techniques": [],
                "last_at": max((e.get("event_at") or "") for e in audit["events"]) or None}
    return {"stage": "USED", "state": NOT_COLLECTED, "source": "", "events": 0, "denied_events": 0,
            "techniques": [], "reason": recorded or "NOT_COLLECTED"}


def exposure_path(cred, exposures, *, finding=None, verification=None, metadata=None) -> dict:
    """
    여섯 단계(EXPOSED·REACHABLE·USABLE·PRIVILEGED·USED·REMOVED), 각각 이 설치가 이미 가진 근거로

    Args:
        cred: 자격증명 (없으면 USED는 NOT_COLLECTED)
        exposures: 노출 목록
        finding: 발견 (모든 위치가 지워졌는지 본다)
        verification: 이미 구한 latest_verification 결과 (없으면 여기서 구한다)
        metadata: credential_metadata 결과

    Returns:
        dict: 판·단계 목록·OBSERVED인 단계 수
    """

    rows = list(exposures or [])
    metadata = metadata or {}
    status = metadata.get("field_status") or {}
    verification = verification or latest_verification(rows, cred)
    firsts = [e.first_seen_at for e in rows if e.first_seen_at]
    lasts = [e.last_seen_at for e in rows if e.last_seen_at]
    locations = merged_locations(rows)
    pending = sum(removal_pending(e, observations) for e, observations in locations)
    current = [e for e, _ in locations if e.status != "REMOVED"]
    removed = [e for e, observations in locations if e.status == "REMOVED" and not removal_pending(e, observations)]
    levels = [str((e.metadata or {}).get("exposure") or "unknown") for e in current]
    past_public = sum(_REACH_RANK.get((e.metadata or {}).get("exposure"), 0) >= 2 for e in removed)
    reach = max(levels, key=lambda level: _REACH_RANK.get(level, 0)) if levels else "unknown"
    usable, outcome = _USABLE.get(verification.state, (NOT_COLLECTED, "NOT_ATTEMPTED"))
    policies = metadata.get("identity_policies") or {}
    summary = policies.get("summary") or {}

    potential = metadata.get("potential_access") or {}
    if policies.get("collection_status") in ("COMPLETE", "PARTIAL"):
        privileged = {"stage": "PRIVILEGED", "state": OBSERVED, "source": "IAM_IDENTITY_POLICIES",
                      "quarantine_policies": summary.get("quarantine_policies") or [],
                      "allows_every_action": bool(summary.get("allow_all_policies")),
                      "denies_every_action": bool(summary.get("deny_all_policies")),
                      "collection_status": policies.get("collection_status") or ""}
    elif potential.get("collection_status") in ("COMPLETE", "PARTIAL"):
        privileged = {"stage": "PRIVILEGED", "state": OBSERVED, "source": "IAM_SIMULATE_PRINCIPAL_POLICY",
                      "collection_status": potential["collection_status"], "quarantine_policies": [],
                      "allowed_actions": sum(row.get("decision") == "ALLOWED" for row in potential.get("actions", []))}
    elif metadata.get("scopes"):
        privileged = {"stage": "PRIVILEGED", "state": OBSERVED, "source": "PROVIDER_SCOPES",
                      "quarantine_policies": [], "scopes": len(metadata["scopes"])}
    else:
        privileged = {"stage": "PRIVILEGED", "state": NOT_COLLECTED, "source": "", "quarantine_policies": [],
                      "reason": policies.get("collection_status") or potential.get("collection_status")
                      or status.get("identity_policies") or status.get("scopes") or "NOT_COLLECTED"}

    if pending:
        gone = (UNDETERMINED, "REMOVAL_PENDING")
    elif (locations and len(removed) == len(locations)) or (not locations and finding is not None and finding.all_locations_removed):
        gone = (OBSERVED, "ALL_LOCATIONS_REMOVED")
    elif removed:
        gone = (OBSERVED, "SOME_LOCATIONS_REMOVED")
    elif rows:
        gone = (NOT_OBSERVED, "STILL_PRESENT")
    else:
        gone = (NOT_COLLECTED, "NOT_COLLECTED")

    reach_state = OBSERVED if _REACH_RANK.get(reach) else UNDETERMINED
    if not current and not pending:
        reach_state = NOT_OBSERVED if removed else NOT_COLLECTED
    stages = [
        {"stage": "EXPOSED", "state": OBSERVED if rows else NOT_COLLECTED, "locations": len(locations),
         "first_seen_at": _iso(min(firsts)) if firsts else None,
         "last_seen_at": _iso(max(lasts)) if lasts else None},
        {"stage": "REACHABLE", "state": reach_state,
         "level": reach.upper() if _REACH_RANK.get(reach) else "UNKNOWN",
         "public_locations": sum(_REACH_RANK.get(level, 0) >= 2 for level in levels),
         "inherited_public_locations": levels.count("public_inherited"),
         "historical_public_locations": past_public,
         "undetermined_locations": pending + sum(not _REACH_RANK.get(level, 0) for level in levels)},
        {"stage": "USABLE", "state": usable, "outcome": outcome, "checked_at": _iso(verification.checked_at)},
        privileged,
        _used_stage(cred, metadata, status) if cred is not None else
        {"stage": "USED", "state": NOT_COLLECTED, "source": "", "events": 0, "denied_events": 0,
         "techniques": [], "reason": "NOT_COLLECTED"},
        # 위치를 지우는 것은 자격증명을 폐기하는 것이 아니다. 다른 곳에서도 둘을 따로 알리므로 여기서도 따로 둔다
        {"stage": "REMOVED", "state": gone[0], "outcome": gone[1], "removed_locations": len(removed),
         "pending_locations": pending, "locations": len(locations)},
    ]
    return {"revision": PATH_REVISION, "stages": stages,
            "observed": sum(stage["state"] == OBSERVED for stage in stages)}
