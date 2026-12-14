"""조직 하나의 노출 전용 세분 PAT(GitHub.com·Enterprise Cloud·GHE.com·Enterprise Server). 실제 읽기 탐침은 전체 토큰 권한의 증명이 아니다."""

import re

from cremore.config import (
    GITHUB_API_VERSION,
    GITHUB_ONBOARDING_MAX_PAGES,
    GITHUB_ONBOARDING_PAGE_SIZE,
)
from cremore.engine.github.host_engine import api_base
from cremore.engine.github.http_request_engine import sso_authorization
from cremore.engine.github.onboarding_contract_model import (
    OnboardingValueError,
    organization_target,
)
from cremore.engine.onboarding.permission_probe_checker import item, json_body, probe

EDITIONS = ("github_com", "enterprise_cloud", "dedicated", "enterprise_server")
# 조직이 SAML SSO를 강제하는데 토큰이 그 조직에 승인되지 않음(GitHub 403의 X-GitHub-SSO 머리글)
SSO_REQUIRED = "GITHUB_SSO_AUTHORIZATION_REQUIRED"


def _scope(value):
    """조직 하나만 가리키는지 (엔터프라이즈·개인 범위는 받지 않는다)"""
    if value.get("enterprise") or value.get("scope") or not value.get("organization"):
        raise OnboardingValueError("GITHUB_PAT_EXPOSURE_ONLY")


def target(connection):
    """저장된 조직(과 GHE.com·Server의 HTTPS 서버)만 사용하고 엔터프라이즈·개인 범위·발급 수집은 거절한다."""
    value = connection["target"]
    _scope(value)
    if connection["edition"] not in EDITIONS or set(connection.get("purposes") or []) - {"exposure"}:
        raise OnboardingValueError("GITHUB_PAT_EXPOSURE_ONLY")
    host = value.get("host")
    return organization_target("github", connection["edition"], {**value, **({"host": "https://" + host} if host else {})})


def credential(fields, scope=None):
    """세분 PAT의 형식(과 받은 대상이 조직 하나인지)만 검사한다. 권한 전체를 읽기 전용이라고 단정하지 않는다."""
    if scope is not None:
        _scope(scope)
    token = fields.get("token", "").strip()
    if not re.fullmatch(r"github_pat_[A-Za-z0-9_]{20,255}", token):
        raise OnboardingValueError("GITHUB_FINE_GRAINED_PAT_REQUIRED")
    return {"credential": {"token": token}}


def _get(client, connection, secrets, path, **kwargs):
    """인증·권한 탐침의 닫힌 GET 목록. 응답 URL·리디렉션을 따라가지 않는다."""
    current = target(connection)
    org = re.escape(current["organization"])
    allowed = rf"(?:/user|/meta|/orgs/{org}(?:/repos)?|/repos/{org}/[A-Za-z0-9_.-]+/(?:contents|actions/runs))"
    if not re.fullmatch(allowed, path):
        raise OnboardingValueError("GITHUB_PAT_EXPOSURE_ONLY")
    token = credential(secrets["credential"])["credential"]["token"]
    return probe(client, "GET", api_base(current.get("host")) + path,
                 headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION,
                          "Authorization": "Bearer " + token}, **kwargs)


def _item(permission, result, current):
    """탐침 결과를 점검 항목으로. SSO 승인이 없어 막힌 403이면 그 까닭과 (머리글이 준) 승인 주소를 단다."""
    row = item(permission, result)
    url = sso_authorization(result[2], current.get("host")) if result[0] == "MISSING" else None
    if url is not None:
        row["detail"] = SSO_REQUIRED
        if url:
            row["sso_url"] = url
    return row


def authenticate(connection, secrets, context):
    """자격의 사용자와 입력 조직을 읽어 확인한다. 조직 자동찾기는 사용하지 않는다."""
    current = target(connection)
    with context.http_client() as client:
        result = _get(client, connection, secrets, "/user")
        if result[0] != "GRANTED":
            return {"status": result[0], "detail": result[1]}
        user = json_body(result[2])
        if not isinstance(user, dict) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", str(user.get("login", ""))):
            return {"status": "ERROR", "detail": "MALFORMED_RESPONSE"}
        if connection["edition"] == "enterprise_server":
            meta = _get(client, connection, secrets, "/meta")
            body = json_body(meta[2])
            version = re.match(r"^(\d+)\.(\d+)", str(body.get("installed_version", ""))) if isinstance(body, dict) else None
            if not version:
                return {"status": "NOT_REPORTED", "detail": "GITHUB_SERVER_VERSION_UNREADABLE"}
            if tuple(map(int, version.groups())) < (3, 17):
                return {"status": "MISSING", "detail": "GITHUB_SERVER_VERSION_UNSUPPORTED"}
        org = _get(client, connection, secrets, "/orgs/" + current["organization"])
        if org[0] != "GRANTED":
            row = _item("authentication", org, current)
            return {key: row[key] for key in ("status", "detail", "sso_url") if key in row}
        body = json_body(org[2])
        if (not isinstance(body, dict) or body.get("type") != "Organization"
                or str(body.get("login", "")).casefold() != current["organization"].casefold()):
            return {"status": "MISSING", "detail": "GITHUB_ORGANIZATION_OWNER_MISMATCH"}
        return {"status": "GRANTED", "subject": user["login"]}


def discover(connection):
    """인증한 입력 조직 하나만 돌려준다. PAT의 /user/orgs 빈 응답은 발견 증거가 아니다."""
    current = target(connection)
    host = current.get("host")
    return [{"label": current["organization"], "target": {"organization": current["organization"],
             **({"host": "https://" + host} if host else {})}, "purposes": ["exposure"]}], "COMPLETE", None


# 빈 저장소·접근 불가 저장소가 이어질 때 Contents를 찔러 보는 저장소 수 상한(넘으면 확인 못 함으로 둔다)
_CONTENTS_PROBES = 20


def check(connection, purpose, secrets, context):
    """저장소 목록·작은 Contents 읽기와 선택 Actions 읽기를 실제 GET으로 확인한다."""
    current = target(connection)
    plan = connection.get("checks", {}).get("requested_plans", {}).get(purpose, connection.get("plans", {}).get(purpose, {}))
    if purpose != "exposure" or plan.get("value_match"):
        raise OnboardingValueError("GITHUB_PAT_EXPOSURE_ONLY")
    unavailable = {"permission": "contents", "status": "NOT_REPORTED", "detail": "GITHUB_PAT_REPOSITORY_READ_UNCONFIRMED"}
    probes = 0
    with context.http_client() as client:
        for page in range(1, GITHUB_ONBOARDING_MAX_PAGES + 1):
            result = _get(client, connection, secrets, "/orgs/" + current["organization"] + "/repos",
                          params={"per_page": GITHUB_ONBOARDING_PAGE_SIZE, "page": page})
            rows = json_body(result[2]) if result[0] == "GRANTED" else None
            valid = (isinstance(rows, list) and len(rows) <= GITHUB_ONBOARDING_PAGE_SIZE and all(isinstance(row, dict)
                     and row.get("name") not in {".", ".."}
                     and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", str(row.get("name", "")))
                     and isinstance(row.get("owner"), dict)
                     and str(row["owner"].get("login", "")).casefold() == current["organization"].casefold() for row in rows))
            if result[0] == "GRANTED" and not valid:
                result = ("ERROR", "MALFORMED_RESPONSE", None)
            answers = [_item("metadata", result, current)]
            if not valid:
                return [*answers, unavailable]
            if page == 1 and not rows:
                # 조직이 세분 PAT 승인을 기다리게 두면 승인 전까지 공개 자원만 읽힌다 — 그럴 수 있다는 것만 알린다(까닭을 단정하지 않는다)
                # https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens
                return [*answers, {**unavailable, "detail": "GITHUB_PAT_NO_REPOSITORY_VISIBLE"}]
            for row in rows:
                probes += 1
                if probes > _CONTENTS_PROBES:
                    return [*answers, unavailable]
                path = "/repos/" + current["organization"] + "/" + row["name"]
                contents = _get(client, connection, secrets, path + "/contents")
                if contents[0] == "GRANTED":
                    answers.append(item("contents", contents))
                    if plan.get("actions_logs", True):
                        answers.append(_item("actions", _get(client, connection, secrets, path + "/actions/runs",
                                                             params={"per_page": 1}), current))
                    return answers
                # 빈 저장소/이 저장소에 접근 불가이면 같은 조직의 다음 후보를 본다. 404 자체는 성공 근거가 아니다.
                checked = _item("contents", contents, current)
                if contents[1] not in {"HTTP_403", "HTTP_404"} or checked.get("detail") == SSO_REQUIRED:
                    return [*answers, checked]
            if len(rows) < GITHUB_ONBOARDING_PAGE_SIZE:
                break
        return [*answers, unavailable]
