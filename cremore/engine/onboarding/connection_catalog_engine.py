"""
연결 마법사가 보여 주는 SaaS·클라우드 목록 (SaaS·클라우드 라이브러리마다 onboarding 모듈에서 읽는다)

``MODULES``에 적힌 모듈은 다음을 정의한다.

``DESCRIPTORS``: 마법사 SaaS·클라우드마다 dict 하나 --
    ``provider``(고유 ID), ``label``/``label_ko``, ``category``(code·cloud·saas·identity),
    ``editions`` [{id, label, label_ko, origin?: bool}],
    ``target`` [{name, label, label_ko, kind, required?, editions?, hint?}] -- 연결이 가리키는 곳이며 비밀이 아니다,
    ``purposes`` {exposure|inventory: {permissions: [{id, label, label_ko, methods?, option?,
    unless?}], plan?: [{name, kind, label, label_ko, ...}]}} -- 용도마다 필요한 것(``methods``: 이 인증 방식에만,
    ``option``: 그 bool 계획 선택이 켜졌을 때만, ``unless``: 꺼졌거나 제공하지 않을 때만 -- 점검은 그래도 답한다)과
    4단계가 묻는 것(계획 필드의 ``edition_defaults`` {edition: 값}은 그 edition에서 ``default``를 대신한다),
  목록 필드는 정확한 HTTPS URL·텍스트·호스트(경로 없는 주소 — 화면이 칩마다 꼴을 본다) 값을 받으려면
  ``item_kind: url|text|host``를 선언할 수 있고, 보통 목록 필드는
  ID·경로 문법을 그대로 쓴다. 승인한 대상의 의미는 SaaS·클라우드가 검사한다.
    ``auth_methods`` [{id, label, label_ko, renewal, purposes, fields, advanced?, editions?, purpose_editions?,
    generated?, new_setup?}] 추천 순서대로: 용도를 (고른 edition에서) 맡는 첫 방식을 마법사가 추천한다.
    ``purpose_editions`` {용도: [edition]}는 그 방식이 어떤 용도를 맡는 edition을 좁힌다.
    ``generated: True``: CreMore가 ``generate``로 자격증명(키 쌍)을 직접 만든다. 그 필드는 무엇에 쓰는지만 말한다,
    ``new_setup: False``: 새 연결에 쓰지 않는 방식(그 방식의 연결은 계속 돈다). ``retired``가 판정한다.
    용도 권한의 ``feature``(선택): 그 권한을 맡는 연동 계약 기능이 용도의 기능과 다를 때(Okta System Log → 감사) —
    기능별 확인 결과가 그 기능의 줄에 둔다(feature_contract_engine.answer_features).
    ``replaced_by``(선택): 새 연결을 대신 만들 SaaS·클라우드. 기존 연결은 계속 돈다.
    ``check_on_sign_in``(선택, bool): "연결 확인" 한 번 — 기능으로 만든 세션의 인증 작업이 같은 작업·예산 안에서 대상 찾기·
    권한 확인·리소스 목록까지 잇는다(cremore.service.onboarding_session_service._check_on_sign_in).
``credential(provider, method, fields) -> {role: envelope}``: 자격증명 필드를 봉인할 envelope로 바꾼다.
    ``"credential"``은 모든 용도가 함께 쓰는 것이다. 인증 방식 칸의 ``role``(선택 칸만)은 그 칸이 ``"credential"`` 밖에 따로
    봉인되는 역할 이름이다: 화면이 칸마다 저장 여부를 보이고, 인증 갱신이 그 칸만 지우며(``clear``), 기능을 빼 남은 기능
    어느 것도 그 칸을 쓰지 않으면 저장할 때 지운다. 칸의 ``file``({accept, encoding, max, pem?})은 화면이 파일로만 받는다.
``supplement(provider, method, fields) -> {role: envelope} | None``(선택): 방식의 선택 필드가 따로 채우는 역할(GitHub
    App의 감사 로그 토큰). 연결이 이미 쓰는 방식에 그 필드만 주면 저장된 ``"credential"`` 옆에 봉인한다. None이면 그
    필드를 따로 받지 않는다.
``generate(provider, method, fields, target) -> ({role: envelope}, public)``(generated 방식이 있는 모듈): CreMore가
    만드는 자격증명과 보여 줘도 되는 부분(예: 공개 JWK) -- 연결의 ``target.generated``로 남는다.
``check(connection, purpose, secrets, context) -> [{permission, status, detail?, found?}]``: worker에서 돈다.
    ``found`` {계획 칸: [값]}은 확인이 찾은 값이다: 하나면 세션이 비운 ``filled_by_check: True`` 칸(필수가 아닌 text)을 채우고,
    여럿이면 화면이 그 값에서 고르게 한다(cremore.service.onboarding_session_service._fill_found).
``children(connection, purpose, plan) -> [child]``: 용도에 필요한 레코드(``cremore.engine.onboarding.child_record_engine``).
    ``connection["activating"]``에는 같은 4단계 호출이 요청한 계획이 모두 들어 있다. 수집의 이름은 대상에서만 나온다:
    바뀐 계획은 자기가 설명하는 수집을 종류·SaaS·클라우드·이름으로 찾는다.
대상·계획 필드, 권한, 인벤토리 유형, 스캔 위치는 ``when: {대상 필드: [값]}``을 가질 수 있다: 대상의 그 필드가 값 중
    하나일 때만 적용한다(예: GitHub의 enterprise·organization 대상). ``"*"``는 값이 있기만 하면 된다는 뜻이다.
``purposes.inventory.types``(선택): 인벤토리가 나열하는 자격증명과 관련 재료 --
    [{id, label, label_ko, description?, description_ko?, permission?(그 용도의 권한 ID),
    role?(기본 "credential", 일치하는 공개 재료는 "public", 그 밖은 "context". 자격증명만 단독 행이 된다),
    credential_type?(더 구체적인 이름이 없을 때 나열한 항목이 받는 코드), editions?,
    support, reasons, match}]. ``support``는 ``INVENTORY_FIELDS`` 순서대로 필드마다 Y(수집기가 API가 준 값을 남긴다),
    P(조건이 맞을 때만), N(API가 주지 않는다) 중 하나다. ``reasons`` {필드: [ko, en]}는 P·N마다 이유를 적는다.
    ``match``는 대안 목록이며 대안마다 나열한 항목에 대한 조건 묶음이고 조건은 모두 맞아야 한다 -- ``provider``(수집의
    SaaS·클라우드, 하나 또는 목록), ``prefix``·``contains``(객체 ID의), ``kind``(객체 종류), ``fact`` + ``in``(점으로 객체 안을
    따라간 사실이 값 중 하나와 같거나, 목록이면 그중 하나를 담음), ``credential_type``(코드들).
    유형은 ``when``(필드처럼 대상 조건)과 ``plan``(수집하는 방법, 적용되는 첫 항목이 정한다)을 가질 수 있다 --
    ``{always: true, when?, editions?}``(거기서는 늘 나열), ``{field}``(bool 계획 필드가 켜거나, 목록 계획 필드가 읽을
    것을 나열) 또는 ``{field, option}``(choices 계획 필드의 선택지). ``plan``이 있는데 적용되는 항목이 없는 유형은 그
    대상에서 나열하지 않는다.
``purposes.exposure.scans``(선택): 노출 스캔이 읽는 것 -- [{id, label, label_ko, description?, description_ko?,
    editions?}], 스캔 위치로 보여 준다.
``prepare(connection) -> [child]``(선택): 점검 전에 있어야 하는 레코드(AWS ExternalId).
``public_defaults(settings) -> {용도: {계획 칸: 기본값}}``(선택): 화면이 미리 채울 설치별 기본값. 카탈로그 응답의 칸 ``default``만 바꾼다.
``plan_problem(roots, purpose, plan) -> code | None``(선택): 정규화한 계획을 모든 대상과 한꺼번에 견줘 거절하는 코드
    (cremore.engine.onboarding.target_engine.normalize_plan). 예: 어느 계정에도 속하지 않는 AWS 비밀 ARN.
    ``children``은 대상을 하나씩만 본다.
``collection_identity_purpose(spec, purpose)``(선택): 수집의 영속 식별에 쓸 용도 이름. 여러 기능이 수집 하나를 나눠
    쓰거나 전용 작업을 따로 구분할 때 쓴다(예: GitHub의 조직 SSO·감사 로그 전용 수집). 다른 대상 좌표는 그대로다.
``ready(repo, settings, connection)``(선택): 설치가 아직 받을 수 없는 연결을 아무것도 저장하기 전에 거절한다(예:
    승인한 스캐너 신원이 없는 AWS).
``feature_plan(purpose, plan, options)``(선택): 기능으로 만든 세션에서 고른 기능(``options`` — {기능 ID: 선택})을 용도의 bool 계획
    칸에 옮긴다(예: Okta·Entra의 감사를 고르면 감사 로그 권한도 확인한다).

등록은 metadata 수집기처럼 명시적이다: SaaS·클라우드 라이브러리를 자동으로 찾지 않는다.
"""

from __future__ import annotations

import logging
import re
from importlib import import_module

from cremore.utils.logger import STACK_ONLY

# 평문 http를 허락하는 확인 칸: GitLab·Jenkins·S3 호환·Gitea·Bitbucket Data Center의 체크 칸(True), Subversion 연결 확인의 고르기 칸("yes")
PLAIN_HTTP_FIELDS = ("insecure_http", "plain_http")

logger = logging.getLogger(__name__)

PURPOSES = ("exposure", "inventory")
# 화면 묶음 이름(identity는 Okta·Entra 카드의 묶음 — 사람 목록 용도가 아니다)
CATEGORIES = ("code", "cloud", "saas", "identity")
# 자격증명이 유효하게 유지되는 방식: 키나 workload identity로 쓸 때마다 발급(AUTOMATIC), 만료가 있는 토큰(EXPIRES),
# 만료 전에 CreMore가 직접 바꾸는 것(ROTATES), OAuth refresh 토큰(REFRESH), 만료되는 것이 없음(NONE)
RENEWALS = ("AUTOMATIC", "EXPIRES", "ROTATES", "REFRESH", "NONE")
FIELD_KINDS = ("text", "name", "url", "id", "list", "secret", "multiline", "choice", "choices", "number", "bool")
# 자격 칸 ``file``: 화면이 파일로만 받는 PEM 개인 키·인증서(브라우저가 읽어 값으로 보낸다 — 64 KiB까지, PEM 머리·꼬리 확인)
PEM_KEY_FILE = {"accept": ".pem,.key", "encoding": "text", "max": 65536, "pem": True}
PEM_CERT_FILE = {"accept": ".pem,.crt,.cer", "encoding": "text", "max": 65536, "pem": True}
CHECK_STATUSES = ("GRANTED", "MISSING", "NOT_REPORTED", "NOT_APPLICABLE", "ERROR")
# 발급 자격증명의 주요 메타데이터 (유형의 ``support`` 문자열이 주는 순서)
INVENTORY_FIELDS = ("id", "name", "created", "expires", "scopes", "creator", "owner", "last_used", "state")
_MATCH_KEYS = {"provider", "prefix", "contains", "kind", "fact", "in", "credential_type"}
_CODE = re.compile(r"[A-Z][A-Z0-9_]{2,80}")

MODULES = (
    "cremore.engine.github.onboarding_engine",
    "cremore.engine.notion.onboarding_engine",
    "cremore.engine.aws.onboarding_engine",
    "cremore.engine.okta.onboarding_engine",
    "cremore.engine.entra.onboarding_engine",
    "cremore.engine.gitlab.onboarding_engine",
    "cremore.engine.gcp.onboarding_engine",
    "cremore.engine.slack.onboarding_engine",
    "cremore.engine.svn.onboarding_engine",
    "cremore.engine.aws.s3_compatible_onboarding_engine",
    "cremore.engine.jenkins.onboarding_engine",
    "cremore.engine.teams.onboarding_engine",
    "cremore.engine.gitea.onboarding_engine",
    "cremore.engine.bitbucket.onboarding_engine",
)
_ID = re.compile(r"[a-z][a-z0-9_]{1,40}")
# 권한 ID는 SaaS·클라우드가 부르는 이름 모양(``okta.users.read``, ``admin:org``)도 받는다.
# 선택지 값: 예: 판 ID·리전 이름
_OPTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_PERMISSION = re.compile(r"[a-z][A-Za-z0-9_.:-]{1,80}")


# descriptor가 마법사 계약에 맞지 않음 (메시지는 틀린 곳, 모르는 SaaS·클라우드는 PROVIDER_UNKNOWN)
# 본문이 pass 하나라 docstring을 달면 pass가 군더더기가 되므로(ruff PIE790) 클래스 위 주석으로 둔다
class CatalogError(ValueError):
    pass


def _labelled(item, where, pattern=_ID):
    """id(없으면 name)가 pattern에 맞고 label·label_ko가 있는지 확인"""
    if not isinstance(item, dict) or not pattern.fullmatch(str(item.get("id") or item.get("name") or "")):
        raise CatalogError(f"{where}: id")
    if not item.get("label") or not item.get("label_ko"):
        raise CatalogError(f"{where}: labels")


def _when(item, where):
    """``when``이 있으면 비어 있지 않은 {필드: [값]} 모양인지 확인"""
    when = item.get("when")
    if when is not None and (not isinstance(when, dict) or not when or any(
            not isinstance(values, list) or not values for values in when.values())):
        raise CatalogError(f"{where}: when")


def applies(item, target) -> bool:
    """
    ``when: {대상 필드: [값]}``이 있는 필드·권한이 ``target``에 적용되는지

    값 목록의 ``"*"``는 설정된 아무 값이나 뜻한다. ``when``이 없으면 늘 적용된다.

    Args:
        item: 필드·권한·유형 정의
        target: 연결 대상 필드

    Returns:
        bool: 조건이 모두 맞으면 True
    """
    return all((target.get(name) if target.get(name) is not None else "") in values
               or ("*" in values and target.get(name) not in (None, "", []))
               for name, values in (item.get("when") or {}).items())


def _fields(fields, where):
    """필드 정의 목록 검사 (이름 중복·kind·item_kind·schedule·선택지)"""
    names = set()
    for field in fields:
        _labelled(field, where)
        _when(field, f"{where} {field['name']}")
        if field.get("kind", "text") not in FIELD_KINDS or field["name"] in names:
            raise CatalogError(f"{where}: {field.get('name')}")
        if "item_kind" in field and (field.get("kind") != "list"
                                     or field["item_kind"] not in {"url", "text", "host"}):
            raise CatalogError(f"{where}: {field['name']} item_kind")
        # 권한 확인이 찾은 값을 칸에 채우지 않고 '더하기' 제안으로만 보인다(관리자가 눌러 승인 — 따라갈 새 주소 등)
        if "suggest_found" in field and (field["suggest_found"] is not True or field.get("kind") != "list"):
            raise CatalogError(f"{where}: {field['name']} suggest_found")
        if "schedule" in field and (type(field["schedule"]) is not bool or field.get("kind") != "number"):
            raise CatalogError(f"{where}: {field['name']} schedule")
        if "filled_by_check" in field and (field["filled_by_check"] is not True or field.get("kind", "text") != "text"
                                           or field.get("required")):
            raise CatalogError(f"{where}: {field['name']} filled_by_check")
        # 자격 칸 role: 주 자격(credential) 밖에 따로 봉인하는 역할 이름(선택 칸만 — 따로 지우거나 기능을 빼면 지운다)
        if "role" in field and (not _ID.fullmatch(str(field["role"])) or field["role"] == "credential" or not field.get("optional")):
            raise CatalogError(f"{where}: {field['name']} role")
        # 자격 칸 file: 화면이 파일로만 받는다(pem이면 PEM 머리·꼬리를 본다)
        if "file" in field and (not isinstance(field["file"], dict) or set(field["file"]) - {"accept", "encoding", "max", "pem"}
                                or field["file"].get("encoding") not in ("text", "base64") or type(field["file"].get("max")) is not int
                                or field["file"].get("pem", False) not in (True, False)
                                or field["file"].get("pem") and field["file"]["encoding"] != "text"):
            raise CatalogError(f"{where}: {field['name']} file")
        if field.get("kind") in ("choice", "choices") or (field.get("kind") == "list" and "options" in field):
            options = field.get("options") or []
            if not options:
                raise CatalogError(f"{where}: {field['name']} options")
            for option in options:
                _labelled(option, f"{where} {field['name']} option", _OPTION)
        names.add(field["name"])


def schedule_fields(provider, purpose):
    """
    용도의 주기 필드 (schedule_minutes 또는 schedule: true)

    이 필드만 바꾸는 것으로는 SaaS·클라우드 접근을 새로 얻지 않는다.

    Args:
        provider: SaaS·클라우드 ID
        purpose: 용도

    Returns:
        list[dict]: 주기 계획 필드 정의
    """
    return [field for field in descriptor(provider)["purposes"].get(purpose, {}).get("plan") or []
            if field["name"] == "schedule_minutes" or field.get("schedule") is True]


def _text_pair(value) -> bool:
    """비어 있지 않은 문자열 두 개짜리 [ko, en]인지"""
    return (isinstance(value, (list, tuple)) and len(value) == 2
            and all(isinstance(item, str) and item.strip() for item in value))


def _binding(binding, plan, edition_ids, where):
    """인벤토리 유형의 plan 항목 하나 검사 (always, 또는 bool·list·choices 계획 필드)"""
    if not isinstance(binding, dict) or not binding:
        raise CatalogError(f"{where}: plan binding")
    if binding.get("always") is True:
        if set(binding) - {"always", "when", "editions"} or set(binding.get("editions") or []) - edition_ids:
            raise CatalogError(f"{where}: plan binding")
        _when(binding, where)
        return
    field = next((f for f in plan if f.get("name") == binding.get("field")), None)
    if field is None or set(binding) - {"field", "option"}:
        raise CatalogError(f"{where}: plan binding {binding.get('field')}")
    kind = field.get("kind", "text")
    if "option" in binding:
        if kind != "choices" or binding["option"] not in {o["id"] for o in field.get("options") or []}:
            raise CatalogError(f"{where}: plan binding {field['name']}:{binding['option']}")
    elif kind not in ("bool", "list"):
        raise CatalogError(f"{where}: plan binding {field['name']} must be a bool or list field")


def _scans(spec, edition_ids, where):
    """노출 스캔 위치 목록 검사"""
    seen = set()
    for item in spec.get("scans") or []:
        _labelled(item, f"{where} scan")
        _when(item, f"{where} scan {item['id']}")
        if item["id"] in seen or bool(item.get("description")) != bool(item.get("description_ko")):
            raise CatalogError(f"{where} scan {item['id']}")
        if set(item.get("editions") or []) - edition_ids:
            raise CatalogError(f"{where} scan {item['id']}: editions")
        seen.add(item["id"])


def _types(spec, permissions, edition_ids, where):
    """인벤토리 유형 목록 검사 (support·reasons·match·role·plan 등)"""
    seen = set()
    for item in spec.get("types") or []:
        _labelled(item, f"{where} type")
        name = f"{where} type {item['id']}"
        if item["id"] in seen:
            raise CatalogError(f"{name}: registered twice")
        seen.add(item["id"])
        _when(item, name)
        bindings = item.get("plan")
        if bindings is not None and (not isinstance(bindings, list) or not bindings):
            raise CatalogError(f"{name}: plan")
        for binding in bindings or []:
            _binding(binding, spec.get("plan") or [], edition_ids, name)
        if bool(item.get("description")) != bool(item.get("description_ko")):
            raise CatalogError(f"{name}: description")
        if item.get("permission") is not None and item["permission"] not in permissions:
            raise CatalogError(f"{name}: permission")
        if item.get("credential_type") is not None and not _CODE.fullmatch(str(item["credential_type"])):
            raise CatalogError(f"{name}: credential_type")
        if item.get("role", "credential") not in ("credential", "public", "context"):
            raise CatalogError(f"{name}: role")
        if "snapshot_only" in item and type(item["snapshot_only"]) is not bool:
            raise CatalogError(f"{name}: snapshot_only")
        if "export_type" in item and (not item.get("snapshot_only") or not _ID.fullmatch(str(item["export_type"]))):
            raise CatalogError(f"{name}: export_type")
        if set(item.get("editions") or []) - edition_ids:
            raise CatalogError(f"{name}: editions")
        support = item.get("support")
        if not isinstance(support, str) or len(support) != len(INVENTORY_FIELDS) or set(support) - set("YPN"):
            raise CatalogError(f"{name}: support")
        reasons = item.get("reasons") or {}
        if not isinstance(reasons, dict) or set(reasons) - set(INVENTORY_FIELDS):
            raise CatalogError(f"{name}: reasons")
        for field, state in zip(INVENTORY_FIELDS, support, strict=True):
            if (state != "Y") != (field in reasons) or (field in reasons and not _text_pair(reasons[field])):
                raise CatalogError(f"{name}: reason for {field}")
        match = item.get("match")
        if not isinstance(match, list) or not match:
            raise CatalogError(f"{name}: match")
        for rule in match:
            if (not isinstance(rule, dict) or not rule or set(rule) - _MATCH_KEYS
                    or ("fact" in rule) != ("in" in rule)
                    or ("in" in rule and (not isinstance(rule["in"], list) or not rule["in"]))):
                raise CatalogError(f"{name}: match rule")


def _fact(facts, path):
    """점으로 나눈 경로를 따라 사실 dict에서 값을 꺼냄 (중간이 dict가 아니면 None)"""
    value = facts
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _matches(rule, item) -> bool:
    """match 규칙 하나의 조건이 나열한 항목에 모두 맞는지"""
    provider = rule.get("provider")
    if provider is not None and item.get("provider") not in ([provider] if isinstance(provider, str) else provider):
        return False
    if "prefix" in rule and not str(item.get("object_id") or "").startswith(rule["prefix"]):
        return False
    if "contains" in rule and rule["contains"] not in str(item.get("object_id") or ""):
        return False
    if "kind" in rule and item.get("object_kind") != rule["kind"]:
        return False
    if "credential_type" in rule and item.get("credential_type") not in rule["credential_type"]:
        return False
    if "fact" in rule:
        value = _fact(item.get("facts") or {}, rule["fact"])
        values = value if isinstance(value, list) else [value]
        if not any(entry in rule["in"] for entry in values if isinstance(entry, (str, int))):
            return False
    return True


def inventory_type(provider: str, item: dict) -> dict | None:
    """
    ``provider``(카탈로그 SaaS·클라우드)가 나열한 항목 하나의 선언된 인벤토리 유형

    Args:
        provider: 카탈로그 SaaS·클라우드 ID
        item: ``provider``(수집의 SaaS·클라우드)·``object_id``·``object_kind``·``facts``(풀어 둔 것)와, 알면 ``credential_type``

    Returns:
        dict | None: match 규칙이 맞는 첫 유형, 없거나 모르는 SaaS·클라우드면 None
    """
    try:
        spec = descriptor(provider)["purposes"].get("inventory") or {}
    except CatalogError:
        logger.debug("inventory_type: handled exception", exc_info=True, extra=STACK_ONLY)
        return None
    return next((kind for kind in spec.get("types") or []
                 if any(_matches(rule, item) for rule in kind["match"])), None)


def _validate(descriptor) -> dict:
    """
    descriptor가 마법사가 보여 줄 수 있는 모양인지 검사

    Args:
        descriptor: SaaS·클라우드 descriptor

    Returns:
        dict: 같은 descriptor

    Raises:
        CatalogError: 틀린 곳을 이름으로 적은 오류
    """
    provider = descriptor.get("provider")
    if not isinstance(provider, str) or not _ID.fullmatch(provider):
        raise CatalogError("provider")
    where = provider
    if not descriptor.get("label") or not descriptor.get("label_ko") or descriptor.get("category") not in CATEGORIES:
        raise CatalogError(f"{where}: label or category")
    if descriptor.get("replaced_by") is not None and (not _ID.fullmatch(str(descriptor["replaced_by"]))
                                                      or descriptor["replaced_by"] == provider):
        raise CatalogError(f"{where}: replaced_by")
    if "check_on_sign_in" in descriptor and type(descriptor["check_on_sign_in"]) is not bool:
        raise CatalogError(f"{where}: check_on_sign_in")
    editions = descriptor.get("editions") or []
    if not editions:
        raise CatalogError(f"{where}: editions")
    for edition in editions:
        _labelled(edition, f"{where} edition")
    _fields(descriptor.get("target") or [], f"{where} target")
    purposes = descriptor.get("purposes") or {}
    if not purposes or set(purposes) - set(PURPOSES):
        raise CatalogError(f"{where}: purposes")
    for purpose, spec in purposes.items():
        if set(spec.get("editions") or []) - {e["id"] for e in editions}:
            raise CatalogError(f"{where} {purpose}: editions")
        choices = {field.get("name") for field in spec.get("plan") or [] if field.get("kind") == "bool"}
        for permission in spec.get("permissions") or []:
            _labelled(permission, f"{where} {purpose} permission", _PERMISSION)
            _when(permission, f"{where} {purpose} permission {permission['id']}")
            selected = permission.get("selected_types")
            if selected is not None and (not isinstance(selected, list) or not selected
                    or any(value not in {option["id"] for field in spec.get("plan") or []
                                         if field.get("name") == "inventory_types"
                                         for option in field.get("options") or []} for value in selected)):
                raise CatalogError(f"{where} {purpose} permission {permission['id']}: selected_types")
            for key in ("option", "unless"):
                if permission.get(key) is not None and permission[key] not in choices:
                    raise CatalogError(f"{where} {purpose} permission {permission['id']}: {key}")
            for key in ("required", "partial"):
                if key in permission and type(permission[key]) is not bool:
                    raise CatalogError(f"{where} {purpose} permission {permission['id']}: {key}")
            if permission.get("nonempty") is not None and permission["nonempty"] not in {
                    f["name"] for f in spec.get("plan") or [] if f.get("kind") in ("list", "choices", "text")}:
                raise CatalogError(f"{where} {purpose} permission {permission['id']}: nonempty")
        _fields(spec.get("plan") or [], f"{where} {purpose} plan")
        for field in spec.get("plan") or []:
            source = field.get("target_default")
            if source is not None:
                original = next((f for f in descriptor.get("target") or [] if f["name"] == source), None)
                if (original is None or original.get("kind", "text") != field.get("kind", "text")
                        or "default" not in field):
                    raise CatalogError(f"{where} {purpose} plan {field['name']}: target_default")
            given = field.get("edition_defaults")
            if given is not None and (not isinstance(given, dict) or "default" not in field
                                      or set(given) - {edition["id"] for edition in editions}
                                      or any(type(value) is not type(field["default"]) for value in given.values())):
                raise CatalogError(f"{where} {purpose} plan {field['name']}: edition_defaults")
        if spec.get("types") is not None and purpose != "inventory":
            raise CatalogError(f"{where} {purpose}: types belong to the inventory")
        if spec.get("scans") is not None and purpose != "exposure":
            raise CatalogError(f"{where} {purpose}: scans belong to the exposure scan")
        _scans(spec, {e["id"] for e in editions}, f"{where} {purpose}")
        _types(spec, {p["id"] for p in spec.get("permissions") or []}, {e["id"] for e in editions}, f"{where} {purpose}")
    methods = descriptor.get("auth_methods") or []
    method_ids = {method.get("id") for method in methods}
    for purpose, spec in purposes.items():
        for permission in spec.get("permissions") or []:
            if set(permission.get("methods") or []) - method_ids:
                raise CatalogError(f"{where} {purpose} permission {permission['id']}: methods")
    seen = set()
    for method in methods:
        _labelled(method, f"{where} auth method")
        if method["id"] in seen or method.get("renewal") not in RENEWALS:
            raise CatalogError(f"{where} auth method {method['id']}")
        seen.add(method["id"])
        if "new_setup" in method and type(method["new_setup"]) is not bool:
            raise CatalogError(f"{where} auth method {method['id']}: new_setup")
        served = method.get("purposes") or []
        if not served or set(served) - set(purposes):
            raise CatalogError(f"{where} auth method {method['id']}: purposes")
        if set(method.get("editions") or []) - {edition["id"] for edition in editions}:
            raise CatalogError(f"{where} auth method {method['id']}: editions")
        narrowed = method.get("purpose_editions", {})
        if not isinstance(narrowed, dict) or set(narrowed) - set(served) or any(
                not isinstance(ids, list) or not ids or set(ids) - {edition["id"] for edition in editions}
                for ids in narrowed.values()):
            raise CatalogError(f"{where} auth method {method['id']}: purpose_editions")
        _fields(method.get("fields") or [], f"{where} auth method {method['id']}")
        support = method.get("auth_first")
        if support is not None and (not isinstance(support, dict) or set(support) != {"context"}
                or not isinstance(support.get("context"), list)
                or any(not isinstance(key, str) for key in support["context"])
                or len(set(support["context"])) != len(support["context"])
                or set(support["context"]) - {f["name"] for f in descriptor.get("target") or []}):
            raise CatalogError(f"{where} auth method {method['id']}: auth_first")
        if method.get("generated") and any(field.get("secret") for field in method.get("fields") or []):
            # CreMore가 만드는 자격증명에는 입력할 비밀이 없다
            raise CatalogError(f"{where} auth method {method['id']}: generated")
    for purpose in purposes:
        if not any(purpose in method["purposes"] for method in methods):
            raise CatalogError(f"{where}: no auth method for {purpose}")
    return descriptor


_APPROVAL_HELP = {
    "value_match": {
        "description": "Read the secret values of the chosen targets in memory and keep only keyed fingerprints, to "
                       "compare exposed values with issued credentials. Off: values are not read "
                       "and value read permissions are not requested.",
        "description_ko": "선택한 대상의 비밀값을 메모리에서만 읽고 keyed 지문만 남겨, 노출된 값을 발급 목록에 있는 값과 "
                          "대조합니다. 끄면 값을 읽지 않고 값 읽기 권한도 요청하지 않습니다."},
}


def _load():
    """MODULES를 불러 descriptor를 검사하고 (SaaS·클라우드 -> descriptor, SaaS·클라우드 -> 모듈)을 만듦 (중복·필수 함수 누락은 CatalogError)"""
    providers, modules = {}, {}
    for name in MODULES:
        module = import_module(name)
        for function in ("credential", "check", "children"):
            if not callable(getattr(module, function, None)):
                raise CatalogError(f"{name}: {function}")
        for descriptor in module.DESCRIPTORS:
            _validate(descriptor)
            for spec in descriptor["purposes"].values():
                for field in (spec or {}).get("plan") or []:
                    # 모든 SaaS·클라우드가 함께 쓰는 승인 항목은 SaaS·클라우드가 따로 정하지 않으면 어디서나 같은 설명을 보여 준다
                    for key, text in (_APPROVAL_HELP.get(field["name"]) or {}).items():
                        field.setdefault(key, text)
            if any(method.get("auth_first") is not None for method in descriptor["auth_methods"]):
                for function_name in ("authenticate", "discover"):
                    if not callable(getattr(module, function_name, None)):
                        raise CatalogError(f"{descriptor['provider']}: {function_name}")
            if descriptor["provider"] in providers:
                raise CatalogError(f"{descriptor['provider']}: registered twice")
            if (any(method.get("generated") for method in descriptor["auth_methods"])
                    and not callable(getattr(module, "generate", None))):
                raise CatalogError(f"{name}: generate")
            providers[descriptor["provider"]] = descriptor
            modules[descriptor["provider"]] = module
    for descriptor in providers.values():
        if descriptor.get("replaced_by") is not None and descriptor["replaced_by"] not in providers:
            raise CatalogError(f"{descriptor['provider']}: replaced_by")
    return providers, modules


_CACHE: dict = {}


def providers() -> dict:
    """
    등록한 SaaS·클라우드 descriptor (처음 부를 때 한 번 불러온다)

    Returns:
        dict: SaaS·클라우드 ID -> descriptor
    """
    if not _CACHE:
        _CACHE["providers"], _CACHE["modules"] = _load()
    return _CACHE["providers"]


def descriptor(provider: str) -> dict:
    """
    SaaS·클라우드 하나의 descriptor

    Args:
        provider: SaaS·클라우드 ID

    Returns:
        dict: descriptor

    Raises:
        CatalogError: PROVIDER_UNKNOWN
    """
    found = providers().get(provider)
    if found is None:
        raise CatalogError("PROVIDER_UNKNOWN")
    return found


def module(provider: str):
    """
    SaaS·클라우드의 onboarding 모듈

    Args:
        provider: SaaS·클라우드 ID

    Returns:
        module: onboarding 모듈

    Raises:
        CatalogError: PROVIDER_UNKNOWN
    """
    descriptor(provider)
    return _CACHE["modules"][provider]


def methods_for(provider: str, purposes, edition: str | None = None) -> list[dict]:
    """
    ``edition``에서 ``purposes``를 모두 맡는 인증 방식 (추천 순서)

    Args:
        provider: SaaS·클라우드 ID
        purposes: 용도 목록
        edition: edition (None이면 edition 조건 없이)

    Returns:
        list[dict]: 인증 방식 정의, 용도 중 하나라도 그 edition을 지원하지 않으면 빈 목록
    """
    wanted = set(purposes)
    specs = descriptor(provider)["purposes"]
    if edition is not None and any(specs.get(p, {}).get("editions")
                                  and edition not in specs[p]["editions"] for p in wanted):
        return []
    return [method for method in descriptor(provider)["auth_methods"] if wanted <= set(method["purposes"])
            and (edition is None or not method.get("editions") or edition in method["editions"])
            and (edition is None or all(edition in method.get("purpose_editions", {}).get(purpose, [edition])
                                        for purpose in wanted))]


def permissions_for(provider: str, purpose: str, method: str, target: dict | None = None) -> list[dict]:
    """
    인증 방식(과 대상을 골랐으면 그 대상)에 대해 용도가 보여 주는 권한 점검 목록

    Args:
        provider: SaaS·클라우드 ID
        purpose: 용도
        method: 인증 방식 ID
        target: 연결 대상 (None이면 when 조건을 보지 않는다)

    Returns:
        list[dict]: 권한 정의
    """
    return [permission for permission in descriptor(provider)["purposes"][purpose].get("permissions") or []
            if (not permission.get("methods") or method in permission["methods"])
            and (target is None or applies(permission, target))]


def retired(method: dict) -> bool:
    """
    새 연결에 쓰지 않는 인증 방식인지: ``new_setup: False``

    Examples:
        retired({"id": "token", "new_setup": False}) -> True
    """
    return method.get("new_setup") is False


def _oauth_view(oauth: dict, settings) -> dict:
    """OAuth 앱 방식이 화면에 보이는 값: 범위와 앱에 적을 돌아오는 주소(콘솔 주소 + 돌아오는 페이지, 설정이 없으면 경로만)"""
    from cremore.config import console_origin

    known = getattr(settings, "console_port", None) is not None  # 콘솔 주소를 정할 수 있는 설정(설치 설정)
    return {"scopes": list(oauth["scopes"]), "redirect_uri": (console_origin(settings) if known else "") + oauth["redirect_path"]}


def public(settings=None) -> list[dict]:
    """
    마법사가 읽는 카탈로그: descriptor만 있고 함수는 없다

    Args:
        settings: 설정이 있으면 SaaS·클라우드 모듈의 ``public_defaults(settings)``가 화면이 미리 채울 계획 기본값을 정한다
            (서버의 계획 검사 기본값은 바뀌지 않는다). 격리 설치면 평문 http 확인 칸(``PLAIN_HTTP_FIELDS``)을 내지 않는다
            (그 연결은 받지 않는다 — ``onboarding_model.refuse_plain_http``)

    Returns:
        list[dict]: SaaS·클라우드 descriptor 목록 (auth_methods는 복사본 — 새 연결에 쓰지 않는 방식은 ``new_setup: False``)
    """
    out = []
    for name, item in providers().items():
        view = {**item, "auth_methods": [{**method, **({"new_setup": False} if retired(method) else {}),
                                          **({"oauth": _oauth_view(method["oauth"], settings)} if "oauth" in method else {})}
                                         for method in item["auth_methods"]]}
        if getattr(settings, "isolated_deployment", False) and "target" in item:
            view["target"] = [field for field in item["target"] if field["name"] not in PLAIN_HTTP_FIELDS]
        prefill = getattr(module(name), "public_defaults", None) if settings is not None else None
        if callable(prefill) and (given := prefill(settings)):
            view["purposes"] = {purpose: {**spec, "plan": [{**field, "default": given[purpose][field["name"]]}
                                                           if field["name"] in given[purpose] else field for field in spec["plan"]]}
                                if purpose in given and spec.get("plan") else spec for purpose, spec in item["purposes"].items()}
        out.append(view)
    return out
