"""
나가는 길: 켠 기능의 허용 주소 목록과 설치 진단 egress_path·internal_ca

1. provider_hosts: SaaS·클라우드 하나 + 켠 기능 + 대상 → 나가야 할 주소 {host, port, feature, side}. SaaS·클라우드마다 함수 하나(HOSTS)를
   두고, 연동 쪽 서비스 계약이 생기면 그 표의 항목을 계약에서 읽는 함수로 바꾼다(부르는 쪽은 그대로)
2. allowlist: 이 설치가 켠 것 전체 — 저장한 연결·기본 신원·찾은 키 확인(모두 관리 쪽)
3. checks: egress_path(관리 쪽 송신 프록시와 목록), internal_ca(회사 CA 묶음). 이미 있는 신호만 읽고 밖으로 부르지 않는다
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit
from urllib.request import getproxies_environment

from cremore.config import (
    ENTRA_GRAPH_ORIGIN,
    ENTRA_LOGIN_ORIGIN,
    GITHUB_ACTIONS_DOWNLOAD_HOSTS,
    SLACK_FILE_HOSTS,
)
from cremore.utils import extra_ca

SUBJECTS_SHOWN = 20  # internal_ca에 싣는 인증서 주체 상한
_REGION = re.compile(r"^arn:aws[a-z-]*:rolesanywhere:([a-z0-9-]+):")


def _github(features, target):
    from cremore.engine.github.host_engine import endpoint, normalize_host

    try:
        host = normalize_host(target.get("host"))
    except ValueError:
        return []
    if not host:
        # 이력 전체 검사의 git 받기·저장소 압축 받기·Actions 실행 로그·산출물 받기(리다이렉트 뒤의 저장소)
        api, web = "api.github.com", ("github.com", "codeload.github.com", *GITHUB_ACTIONS_DOWNLOAD_HOSTS)
    elif host.endswith(".ghe.com"):
        api, web = f"api.{host}", (host,)
    else:
        # GitHub Enterprise Server는 API·웹이 같은 주소(포트를 적었으면 그 포트)
        name, port = endpoint(host)
        return [(name, port, f) for f in features]
    return [(api, 443, f) for f in features] + [(h, 443, "exposure") for h in web if "exposure" in features]


def _gitlab(features, target):
    from cremore.engine.gitlab.address_engine import hostname

    # 포트·하위 경로가 있는 회사 GitLab 주소(평문 http 연결은 기본 포트 80)
    host, port = hostname(str(target.get("host") or "gitlab.com").lower(), target.get("insecure_http") is True)
    return [(host, port, f) for f in features]


def _aws(features, target):
    # 한계: 상업 파티션 주소만(GovCloud·중국은 그 파티션 도메인), S3 버킷 주소(<버킷>.s3.<리전>…)는 펼치지 않는다 — 와일드카드 없음
    regions = [r for r in target.get("regions") or [] if isinstance(r, str) and re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", r)]
    out = []
    for feature in features:
        if feature == "base_identity":
            out += [(f"{service}.{r}.amazonaws.com", 443, feature) for r in regions for service in ("rolesanywhere", "sts")]
            # 콘솔·작업자의 서버 신원 확인(GetCallerIdentity·GetRole)은 설치 지역(AWS_REGION)의 STS와 IAM으로 간다
            sdk = target.get("sdk_region")
            if isinstance(sdk, str) and re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", sdk):
                out += [(f"sts.{sdk}.amazonaws.com", 443, feature)] if sdk not in regions else []
                out.append(("iam.amazonaws.com", 443, feature))
            continue
        out += [(h, 443, feature) for h in ("iam.amazonaws.com", "sts.amazonaws.com", "organizations.us-east-1.amazonaws.com")]
        # 한계: 고른 수집(키 쌍 밖의 인증서·API 키·관리 암호 — iot·acm·appsync·cognito-idp·geo·rds 등)과 Identity Center
        # 포털(portal.sso)은 펼치지 않는다. 그 서비스는 쓰는 지역의 <서비스>.<리전>.amazonaws.com을 더 연다(docs/NETWORK.md의 방화벽 표)
        out += [(f"{service}.{r}.amazonaws.com", 443, feature) for r in regions
                for service in ("sts", "ec2", "cloudtrail", "s3", "secretsmanager", "ssm")]
        if feature == "exposure" and target.get("s3_endpoint_url"):
            out.append((urlsplit(str(target["s3_endpoint_url"])).hostname, 443, feature))  # 노출 탐지가 고른 S3 주소
    return out


def _gcp(features, target):
    from cremore.engine.gcp import asset_inventory_engine as assets
    from cremore.engine.gcp import key_inventory_sync as keys
    from cremore.engine.gcp import service_account_engine as accounts
    from cremore.engine.gcp import x509_federation_engine as x509

    # 수집 코드가 부르는 주소 그대로 읽는다(목록이 코드와 어긋나지 않게)
    base = (x509.STS_URL, x509.IAM_URL)
    collect = (accounts.TOKEN_URL, keys.IAM, assets.ASSET_API, assets.LOG_URL)
    return [(urlsplit(url).hostname, 443, feature) for feature in features
            for url in (base if feature == "base_identity" else collect)]


def _target(row: Mapping, purposes: Iterable[str]) -> dict:
    """연결 대상 + 켠 용도의 계획에 적은 리전. AWS는 리전을 대상이 아니라 용도마다의 계획(regions·inventory_regions·
    cloudtrail_regions·identity_store_region 등)에 둔다. 노출 탐지가 고른 S3 주소(s3_endpoint_url)와 Jenkins 산출물 저장소
    주소(artifact_hosts)도 싣는다"""
    target = dict(row.get("target") or {})
    regions = set(target.get("regions") or [])
    for purpose in purposes:
        for key, value in ((row.get("plans") or {}).get(purpose) or {}).items():
            if key == "regions" or key.endswith(("_region", "_regions")):
                regions.update(value if isinstance(value, list | tuple) else [value])
            elif key in ("s3_endpoint_url", "artifact_hosts") and value:  # Jenkins 노출 탐지가 적은 산출물 저장소 주소
                target[key] = value
    if regions:
        target["regions"] = sorted(r for r in regions if isinstance(r, str))
    return target



def _svn(features, target):
    """연결 대상(과 그 저장소들)의 SVN 주소: 호스트와 포트(https 443, http 80, svn 3690, svn+ssh 22 — file://은 나가지 않는다)"""
    ports = {"https": 443, "http": 80, "svn": 3690, "svn+ssh": 22}
    urls = [target.get("url"), *((root.get("target") or {}).get("url") for root in target.get("roots") or [])]
    out = []
    for url in dict.fromkeys(u for u in urls if isinstance(u, str)):
        parts = urlsplit(url)
        if parts.scheme in ports and parts.hostname:
            out += [(parts.hostname, parts.port or ports[parts.scheme], f, parts.scheme) for f in features]
    return out


def _address(name):
    """대상 칸 하나의 서버 주소(평문 http를 확인한 연결은 http 주소 — 기본 포트 80)"""

    def rule(features, target):
        parts = urlsplit(str(target.get(name) or ""))
        port = parts.port or (80 if parts.scheme == "http" else 443)
        return [(parts.hostname, port, f, parts.scheme) for f in features] if parts.scheme in ("https", "http") and parts.hostname else []

    return rule


def _fixed(*hosts):
    return lambda features, target: [(h, 443, f) for f in features for h in hosts]


def _target_host(name, default):
    return lambda features, target: [(str(target.get(name) or default).lower(), 443, f) for f in features]


# SaaS·클라우드 → (켠 기능, 대상) → [(host, port, 기능)]. 연동 쪽 서비스 계약이 생기면 그 항목을 계약에서 읽는 함수로 바꾼다.
HOSTS = {
    "github": _github,
    "gitlab": _gitlab,
    "svn": _svn,
    "okta": _target_host("organization", ""),
    "entra": _fixed(urlsplit(ENTRA_LOGIN_ORIGIN).hostname, urlsplit(ENTRA_GRAPH_ORIGIN).hostname),
    "notion": _fixed("api.notion.com"),
    # 노출 탐지는 감시 채널에 올린 파일도 받는다(SLACK_FILE_HOSTS)
    "slack": lambda features, target: _fixed("slack.com")(features, target) + [
        (host, 443, "exposure") for host in SLACK_FILE_HOSTS if "exposure" in features],
    "aws": _aws,
    "gcp": _gcp,
    # S3 호환 저장소 주소(가상 호스트 방식이면 <버킷>.<호스트>로도 나간다 — 한계: 버킷마다 펼치지 않는다)
    "s3_compatible": _address("endpoint"),
    # Jenkins 서버 주소(포트·하위 경로)와, 산출물 받기를 넘겨받는 저장소 주소(연결에 적은 것만 — Artifact Manager on S3 등)
    "jenkins": lambda features, target: _address("url")(features, target) + [
        host for origin in target.get("artifact_hosts") or [] for host in _address("origin")(features, {"origin": origin})],
    "teams": _fixed("login.microsoftonline.com", "graph.microsoft.com"),  # 앱 토큰·Microsoft Graph
    "gitea": _address("url"),  # Gitea 서버 주소(API와 git pack 받기가 같은 주소)
    "forgejo": _address("url"),  # Forgejo 서버 주소(Gitea와 같다)
    # Bitbucket Cloud는 API·웹(git·압축 파일), Data Center는 서버 주소
    "bitbucket": lambda features, target: _address("url")(features, target) or (
        [(h, 443, f) for f in features for h in ("api.bitbucket.org", "bitbucket.org")] if target.get("workspace") else []),
}


def provider_hosts(provider: str, features: Iterable[str], target: Mapping | None = None, *,
                   scheme: bool = False) -> list[dict]:
    """
    SaaS·클라우드 하나가 켠 기능으로 나가야 할 주소

    Args:
        provider: SaaS·클라우드 이름(aws·github·gitlab·gcp·notion·okta·entra·slack·svn)
        features: 켠 기능(연결의 용도 exposure·inventory, 기본 신원 base_identity)
        target: 연결 대상(github host, gitlab host, okta organization, aws regions, svn url)
        scheme: 주소의 스킴(https·http·svn·svn+ssh)도 싣는다(도입 전 점검이 TLS까지 볼지 정한다 — 설치 진단에는 싣지 않는다)

    Returns:
        list[dict]: [{host, port, feature("<SaaS·클라우드>.<기능>"), side("management")}] — 모르는 SaaS·클라우드는 []
    """
    rule = HOSTS.get(provider)
    picked = sorted({str(f) for f in features})
    if rule is None or not picked:
        return []
    # 규칙은 (host, port, 기능) 또는 TLS가 아닐 수 있는 주소면 (host, port, 기능, 스킴)
    return [{"host": host, "port": port, "feature": f"{provider}.{feature}", "side": "management",
             **({"scheme": (how or ["https"])[0]} if scheme else {})}
            for host, port, feature, *how in rule(picked, dict(target or {})) if host]


def _region(arn) -> str | None:
    found = _REGION.match(str(arn or ""))
    return found.group(1) if found else None


# 찾은 키 확인(검증기가 부르는 서비스 호스트)의 송신 항목 기능 이름. 닿지 않으면 그 서비스의 키가 결론 없음으로 남을 뿐이라
# 도입 전 점검은 FAIL이 아니라 WARN으로 본다(수집·탐지는 그대로 돈다)
VERIFICATION_FEATURE = "verification.found_credentials"


def _verification(repo, settings) -> list[dict]:
    """찾은 키 확인이 켜져 있으면 검증기가 부르는 고정 호스트(관리 쪽 작업자)
    한계: 출처마다 정해지는 호스트(자체 GitLab — GitLab 연결 줄에 있다, Azure 지역 엔드포인트 <지역>.api.cognitive.microsoft.com)는
    와일드카드가 없어 싣지 않는다"""
    from cremore.engine.detection.provider_verifier_engine import verification_services
    from cremore.engine.scanning import verification_switch_store as verification_switch

    # DB가 없는 설치 전 점검(repo None)은 설치 설정만 본다
    if not getattr(settings, "verification_enabled", False) or (repo is not None and not verification_switch.switch(repo)["enabled"]):
        return []
    entries = [{"host": host, "port": 443, "feature": VERIFICATION_FEATURE, "side": "management"}
               for hosts in verification_services().values() for host in hosts]
    # SSH 개인 키의 공개 키 질의(TCP 22, 프록시 없이): 클라우드 셋과 연동한 GHES·자체 GitLab
    from cremore.engine.detection.ssh_key_verifier_engine import HOSTS as SSH_HOSTS
    from cremore.engine.github.scan_switch_store import _gitlab_hosts, known_hosts
    connected = (*known_hosts(repo), *_gitlab_hosts(repo)) if repo is not None else ()
    ssh_hosts = dict.fromkeys([host for host, _port, _kind, _pin in SSH_HOSTS]
                              + [host.split(":")[0].lower() for host in connected if host])
    entries += [{"host": host, "port": 22, "feature": VERIFICATION_FEATURE, "side": "management",
                 "scheme": "ssh"} for host in ssh_hosts]
    return entries


def allowlist(repo, settings, saved, *, scheme: bool = False) -> list[dict]:
    """
    이 설치가 켠 기능의 허용 주소(같은 host·port·side는 한 줄, 기능은 쉼표로 묶는다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        saved: 저장된 SaaS·클라우드 연결 행(provider·target·purposes·disabled_purposes·status)
        scheme: 줄마다 주소의 스킴도 싣는다(provider_hosts, 고정 주소는 https)
    """
    from cremore.config import roles_anywhere_config_path
    from cremore.engine.aws.roles_anywhere_engine import targets

    entries = []
    for row in saved:
        if row.get("status") != "DISABLED":
            purposes = set(row.get("purposes") or []) - set(row.get("disabled_purposes") or [])
            entries += provider_hosts(row.get("provider", ""), purposes, _target(row, purposes), scheme=scheme)
    path = roles_anywhere_config_path()
    if path and (region := _region(targets(path).get("trust_anchor_arn"))):
        entries += provider_hosts("aws", ["base_identity"], {"regions": [region], "sdk_region": getattr(settings, "aws_region", "")})
    if getattr(settings, "gcp_x509_audience", ""):
        entries += provider_hosts("gcp", ["base_identity"])
    entries += _verification(repo, settings)
    merged: dict[tuple, dict] = {}
    for entry in entries:
        if scheme:
            entry.setdefault("scheme", "https")
        else:
            entry.pop("scheme", None)
        key = (entry["side"], entry["host"], entry["port"])
        if key not in merged:
            merged[key] = dict(entry)
        elif entry["feature"] not in merged[key]["feature"].split(","):
            merged[key]["feature"] += "," + entry["feature"]
    return [merged[key] for key in sorted(merged)]


def _proxy_authority(url) -> str | None:
    """프록시 주소의 host:port(사용자·비밀번호는 싣지 않는다)"""
    parts = urlsplit(str(url or ""))
    if not parts.hostname:
        return None
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{host}:{parts.port or (443 if parts.scheme == 'https' else 80)}"


def _internal_ca(settings, add) -> None:
    from cryptography import x509

    path = getattr(settings, "extra_ca_file", "")
    found = extra_ca.certificates(path) if path else []
    if found == []:  # 정하지 않았거나 빈 자리표시 파일
        return
    if found is None:
        add("internal_ca", "FAIL", "INTERNAL_CA_UNREADABLE")
        return
    certs = [x509.load_pem_x509_certificate(pem) for pem in found]
    add("internal_ca", "OK", "INTERNAL_CA_LOADED", subjects=[c.subject.rfc4514_string() for c in certs][:SUBJECTS_SHOWN],
        not_after=min(c.not_valid_after_utc for c in certs).strftime("%Y-%m-%dT%H:%M:%SZ"))


def checks(repo, settings, saved, add) -> None:
    """
    설치 진단 egress_path(늘)와 internal_ca(회사 CA 묶음을 줬을 때)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        saved: 저장된 SaaS·클라우드 연결 행
        add: 설치 진단의 항목 더하기
    """
    management = _proxy_authority(getproxies_environment().get("https"))
    add("egress_path", "OK", "EGRESS_VIA_COMPANY_PROXY" if management else "EGRESS_DIRECT", management_proxy=management,
        allowlist=allowlist(repo, settings, saved))
    _internal_ca(settings, add)
