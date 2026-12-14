"""
연동 계약: 기능 → 자격 칸 → 권한 (서비스 페이지의 기능 체크가 읽는 모양)

1. FEATURES: 공통 기능 ID와 쓰임(read = 연동 — 콘솔에 넣고 CreMore가 봉인)
2. 기능끼리 기대는 것: 계약의 ``needs``·``include_if_supported``(같은 서비스에서 잠겨 켜지는 기능)
3. 계약: SaaS·클라우드 onboarding 모듈의 ``CONTRACTS``(서비스마다 하나). 없으면 옛 descriptor에서 기계적으로 만든다(legacy)
4. requirements: 체크한 기능에 필요한 칸·권한(저장하지 않는다)
5. feature_results: 권한 확인이 막는 답을 기능마다 통과·부족·지원 안 함·확인 전으로

계약 모양(``CONTRACTS``의 항목):
    ``provider``, ``editions`` [{id, label, label_ko}] -- 받는 판만,
    ``credentials`` [{id, use: read|write, label, label_ko, editions?, method?, fields}] -- 자격 칸(계약 순서 = 화면 순서).
    ``method``는 그 칸의 값을 받는 연결 설정 인증 방식(없으면 칸 ID). ``alternates`` {인증 방식 ID: [필드 이름]}(선택)는 그 필드를
    채우면 그 방식으로 받는다(예: CreMore가 만드는 인증서 대신 회사 인증서를 넣으면 넣은 인증서 방식). 필드의 ``fills`` [{field, features, editions?}]는 그 필드
    값 하나를 그 판·기능에 드는 인증 방식 필드 여럿에 넣는다(관리자 PAT 하나가 여러 역할을 맡을 때),
    ``features`` [{id, label?, label_ko?, summary?, summary_ko? -- 기능 카드 이름 아래 한 줄(무엇을 대상으로 하는지),
    description?, description_ko? -- 기능 카드 풍선·선택한 기능 상세의 설명(판으로 가를 수 없는 조건 — GitLab 감사 로그의 요금제 —
    도 여기, 줄바꿈은 \n), editions?, options?: [{name, label, label_ko, default, description?, description_ko? -- 선택 이름 아래 설명}],
    at_least_one?: [선택 이름] -- 이 가운데 하나는 켜야 한다(AWS 노출 탐지의 S3·EC2), needs?: [기능 ID],
    permissions: [{id, label, label_ko, credential, editions?, option?, unless?, partial?, when?, conditional?}]}],
    ``key_owner`` -- KEY_OWNER_STEPS 순서의 부분열.
    ``editions``가 없는 칸·기능·권한은 계약의 모든 판에 든다. 기능의 ``editions`` 밖의 판에서 그 기능은 "지원 안 함"이다.
    ``when``(대상 필드 조건)·``conditional``(고른 대상·범위에 따라)이 있는 권한은 안내에서 ``conditional``로 보인다.
"""

from __future__ import annotations

from cremore.engine.onboarding import connection_catalog_engine as catalog

# 기능 ID -> (쓰임, 영어 이름, 한국어 이름). 공유 코드는 이 ID로만 기능을 가른다
FEATURES = {
    "inventory": ("read", "Collect issued credential records", "발급된 자격증명 목록 수집"),
    "keys": ("read", "Collect key records", "키 목록 수집"),
    "exposure": ("read", "Find exposed credentials", "노출된 키·토큰 찾기"),
    "audit": ("read", "Collect audit logs", "감사 로그 수집"),
    "alerts": ("read", "Send alerts and coordinate response", "채널로 알림 전송·대응"),
}
USES = ("read", "write")
# 옛 descriptor의 용도 -> 기능
LEGACY_FEATURES = {"inventory": "inventory", "exposure": "exposure"}
# 옛 용도의 기능이 아니어도 그 용도로 도는 기능 -> 용도(Okta·Entra의 키 목록과 감사 로그는 발급 목록 용도로 돈다 — 감사 로그만
# 고를 수 있는 GitLab은 발급 목록 계획이 발급 목록 없이 감사만 읽는다)
_PURPOSE_OF = {"keys": "inventory", "audit": "inventory"}
# 키 주인을 찾는 단계(앞에서 찾으면 멈춘다 — 모두 서비스 쪽 이름이고 사람 디렉터리와 잇지 않는다)
KEY_OWNER_STEPS = ("owner_tag", "creator_audit", "name")
STATES = ("SELECTED", "LOCKED", "SUGGESTED", "UNSUPPORTED")
# 켜지는 기능(체크한 것과 그것이 기대서 잠긴 것). SUGGESTED는 함께 켤 수 있으나(기본 꺼짐) 체크하지 않은 것이라 칸·권한·결과가 없다
ON = ("SELECTED", "LOCKED")
# 계약의 ``include_if_supported``를 잠그지 않고 SUGGESTED로 내는 기능: 노출 탐지는 발급 목록 없이도 같은 키를 찾는다(대조·주인·사용
# 이력만 빠진다). 다른 기능(GitHub 감사·실시간 — 수집 App의 발급 목록 수집으로 돈다)의 ``include_if_supported``는 잠근다
SUGGESTING = ("exposure",)
RESULTS = ("PASSED", "LACKING", "UNSUPPORTED", "UNCHECKED")


class ContractError(ValueError):
    """계약이 틀렸거나(메시지는 틀린 곳) 체크가 계약에 맞지 않음(메시지는 고정 코드)"""


def _subset(values, allowed) -> bool:
    return isinstance(values or [], list) and not set(values or []) - set(allowed)


def _applies(item: dict, edition: str) -> bool:
    """``editions``가 없거나 그 판이 들어 있으면 그 판에 든다"""
    return not item.get("editions") or edition in item["editions"]


def validate(contract: dict, descriptor: dict) -> dict:
    """
    계약이 기능 체크가 읽을 수 있는 모양인지 검사한다

    Args:
        contract: 연동 계약
        descriptor: 같은 서비스의 카탈로그 descriptor

    Returns:
        dict: 같은 계약

    Raises:
        ContractError: 틀린 곳을 이름으로 적은 오류
    """
    where = str(contract.get("provider"))
    if contract.get("provider") != descriptor["provider"]:
        raise ContractError(f"{where}: provider")
    editions = contract.get("editions") or []
    for edition in editions:
        catalog._labelled(edition, f"{where} edition")
    edition_ids = [e["id"] for e in editions]
    if not editions or not _subset(edition_ids, [e["id"] for e in descriptor["editions"]]) or len(set(edition_ids)) != len(edition_ids):
        raise ContractError(f"{where}: editions")
    slots = {}
    for slot in contract.get("credentials") or []:
        catalog._labelled(slot, f"{where} credential")
        if (slot["id"] in slots or slot.get("use") not in USES or not _subset(slot.get("editions"), edition_ids)
                or not isinstance(slot.get("method", ""), str)):
            raise ContractError(f"{where} credential {slot['id']}")
        catalog._fields(slot.get("fields") or [], f"{where} credential {slot['id']}")
        alternates = slot.get("alternates") or {}
        names = {field["name"] for field in slot.get("fields") or []}
        if not isinstance(alternates, dict) or any(
                method not in {m["id"] for m in descriptor["auth_methods"]} or not isinstance(fields, list) or not fields
                or not set(fields) <= names for method, fields in alternates.items()):
            raise ContractError(f"{where} credential {slot['id']}: alternates")
        slots[slot["id"]] = slot
    declared_features = {feature.get("id") for feature in contract.get("features") or []}
    for slot in slots.values():
        for field in slot.get("fields") or []:
            for fill in field.get("fills") or []:
                if (not isinstance(fill, dict) or not catalog._ID.fullmatch(str(fill.get("field") or ""))
                        or not fill.get("features") or not _subset(fill["features"], declared_features)
                        or not _subset(fill.get("editions"), edition_ids)):
                    raise ContractError(f"{where} credential {slot['id']} field {field['name']}: fills")
    features = {}
    for feature in contract.get("features") or []:
        name = f"{where} feature {feature.get('id')}"
        if (feature.get("id") not in FEATURES or feature["id"] in features or not _subset(feature.get("editions"), edition_ids)
                or ("description" in feature) != ("description_ko" in feature)
                or ("summary" in feature) != ("summary_ko" in feature)
                or any(key in feature and not (isinstance(feature[key], str) and feature[key])
                       for key in ("description", "description_ko", "summary", "summary_ko"))):
            raise ContractError(name)
        options = set()
        for option in feature.get("options") or []:
            catalog._labelled(option, f"{name} option")
            # 설명(선택 이름 아래 한 줄)은 영어·한국어 짝으로, 빈 글 없이
            if (option["name"] in options or type(option.get("default", False)) is not bool
                    or ("description" in option) != ("description_ko" in option)
                    or any(key in option and not (isinstance(option[key], str) and option[key])
                           for key in ("description", "description_ko"))):
                raise ContractError(f"{name} option {option['name']}")
            options.add(option["name"])
        if not _subset(feature.get("at_least_one"), options):
            raise ContractError(f"{name} at_least_one")
        for permission in feature.get("permissions") or []:
            catalog._labelled(permission, f"{name} permission", catalog._PERMISSION)
            catalog._when(permission, f"{name} permission {permission['id']}")
            slot = slots.get(permission.get("credential"))
            # 읽기 기능은 [연동] 칸만, 쓰기 기능은 쓰기 칸만 쓴다(읽기·쓰기 자격을 섞지 않는다)
            if slot is None or slot["use"] != FEATURES[feature["id"]][0]:
                raise ContractError(f"{name} permission {permission['id']}: credential")
            if (not _subset(permission.get("editions"), edition_ids)
                    or any(permission.get(key) is not None and permission[key] not in options for key in ("option", "unless"))
                    or any(key in permission and type(permission[key]) is not bool for key in ("partial", "conditional"))):
                raise ContractError(f"{name} permission {permission['id']}")
        features[feature["id"]] = feature
    for fid, feature in features.items():
        for dep in (*(feature.get("needs") or []), *(feature.get("include_if_supported") or [])):
            if dep not in features or dep == fid:
                raise ContractError(f"{where} feature {fid}: needs {dep}")
    for purpose, spec in descriptor["purposes"].items():
        for permission in spec.get("permissions") or []:
            if permission.get("feature") is not None and permission["feature"] not in features:
                raise ContractError(f"{where} {purpose} permission {permission['id']}: feature")
    owner = list(contract.get("key_owner") or [])
    if [step for step in KEY_OWNER_STEPS if step in owner] != owner:
        raise ContractError(f"{where}: key_owner")
    return contract


def legacy(descriptor: dict) -> dict:
    """
    옛 descriptor(용도·인증 방식)를 연동 계약으로 기계적으로 바꾼다

    용도마다 기능 하나(LEGACY_FEATURES), 판마다 그 용도의 추천 인증 방식(새 연결에 쓰는 첫 방식)이 칸 하나(칸 ID = 방식 ID,
    쓰임 read)다. 권한은 그 방식에 드는 것 가운데 ``required: false``가 아닌 것이고, 계획 칸에 따라 필요한 것(``nonempty``·
    ``selected_types``·``when``)은 ``conditional``이다. 선택은 권한이 가리키는 bool 계획 칸이다.
    한계: 키 주인 단계는 비어 있다 — 그 SaaS·클라우드가 자기 ``CONTRACTS``로 바꿀 때 채운다

    Args:
        descriptor: 카탈로그 descriptor

    Returns:
        dict: 연동 계약
    """
    provider = descriptor["provider"]
    editions = [e for e in descriptor["editions"] if e.get("new_setup") is not False]
    slots, features = {}, []
    for purpose, spec in descriptor["purposes"].items():
        chosen = {}
        for edition in editions:
            method = next((m for m in catalog.methods_for(provider, [purpose], edition["id"]) if not catalog.retired(m)), None)
            if method is not None:
                chosen[edition["id"]] = method
        if not chosen:
            continue
        permissions = []
        for edition_id, method in chosen.items():
            slot = slots.setdefault(method["id"], {"id": method["id"], "use": "read", "label": method["label"],
                                                   "label_ko": method["label_ko"], "editions": [], "fields": method.get("fields") or []})
            if edition_id not in slot["editions"]:
                slot["editions"].append(edition_id)
            for permission in catalog.permissions_for(provider, purpose, method["id"]):
                if permission.get("required", True) is False:
                    continue
                found = next((p for p in permissions if p["id"] == permission["id"] and p["credential"] == method["id"]
                              and p.get("when") == permission.get("when")), None)
                if found is None:
                    found = {"id": permission["id"], "label": permission["label"], "label_ko": permission["label_ko"],
                             "credential": method["id"], "editions": [],
                             **{key: permission[key] for key in ("option", "unless", "partial", "when") if permission.get(key) is not None}}
                    if permission.get("nonempty") or permission.get("selected_types"):
                        found["conditional"] = True
                    permissions.append(found)
                found["editions"].append(edition_id)
        named = {p[key] for p in permissions for key in ("option", "unless") if p.get(key)}
        options = [{"name": field["name"], "label": field["label"], "label_ko": field["label_ko"], "default": field.get("default") is True}
                   for field in spec.get("plan") or [] if field.get("kind") == "bool" and field["name"] in named]
        # 기능 이름: 용도에 ``feature_label``·``feature_label_ko``가 있으면 그것(어디서 찾는지 — "빌드 로그·산출물에서 노출된 키·토큰 찾기"),
        # 없으면 공통 이름(FEATURES). 자기 CONTRACTS가 있는 서비스의 이름과 같은 꼴로 맞춘다
        named_feature = {"label": spec["feature_label"], "label_ko": spec["feature_label_ko"]} if spec.get("feature_label") else {}
        features.append({"id": LEGACY_FEATURES[purpose], **named_feature, "editions": list(chosen), "options": options, "permissions": permissions})
    return {"provider": provider, "editions": [{key: e[key] for key in ("id", "label", "label_ko")} for e in editions],
            "credentials": list(slots.values()), "features": features, "key_owner": []}


_CACHE: dict = {}


def contracts() -> dict:
    """
    등록한 서비스의 연동 계약 (처음 부를 때 한 번 만들고 검사한다)

    Returns:
        dict: SaaS·클라우드 ID -> 계약(+ 그 서비스의 카탈로그 분류 ``category``)
    """
    if not _CACHE:
        found = {}
        for provider, descriptor in catalog.providers().items():
            native = {item["provider"]: item for item in getattr(catalog.module(provider), "CONTRACTS", ())}
            found[provider] = {**validate(native.get(provider) or legacy(descriptor), descriptor), "category": descriptor["category"]}
        _CACHE.update(found)
    return _CACHE


def contract(provider) -> dict:
    """
    서비스 하나의 연동 계약

    Raises:
        ContractError: PROVIDER_UNKNOWN
    """
    found = contracts().get(provider) if isinstance(provider, str) else None
    if found is None:
        raise ContractError("PROVIDER_UNKNOWN")
    return found


def answer_features(descriptor: dict, plans: dict) -> tuple[dict, set]:
    """
    연결 설정의 권한 확인 답을 기능으로 옮기는 표와 확인한 기능

    답은 그 용도의 기능(LEGACY_FEATURES)에 들고, descriptor 권한이 ``feature``로 다른 기능을 맡으면 그 기능에 든다(Okta System Log →
    감사). 확인한 기능은 계획이 있는 용도의 기능과, 그 계획이 켠(``option`` — 없으면 늘) 그런 권한의 기능이다.

    Args:
        descriptor: 카탈로그 descriptor
        plans: {용도: 계획} — 이 확인이 본 계획

    Returns:
        tuple: ({(용도, 권한 ID): 기능 ID}, 확인한 기능 ID 집합)

    Examples:
        answer_features(okta, {"inventory": {"audit": True}})
            -> ({("inventory", "okta.apiTokens.read"): "keys", ("inventory", "okta.logs.read"): "audit"}, {"inventory", "keys", "audit"})
    """
    owned, checked = {}, set()
    for purpose, plan in plans.items():
        if purpose in LEGACY_FEATURES:
            checked.add(LEGACY_FEATURES[purpose])
        for permission in (descriptor["purposes"].get(purpose) or {}).get("permissions") or []:
            if permission.get("feature"):
                owned[(purpose, permission["id"])] = permission["feature"]
                if not permission.get("option") or (plan or {}).get(permission["option"]) is True:
                    checked.add(permission["feature"])
    return owned, checked


def legacy_purposes(features) -> list[str]:
    """기능에서 옛 용도(연결 설정 세션이 아직 쓰는 이름)를 만든다. 키 목록·감사 로그는 발급 목록 용도로 돈다(_PURPOSE_OF)

    Examples:
        legacy_purposes(["keys", "audit"]) -> ["inventory"]
        legacy_purposes(["audit"]) -> ["inventory"]
    """
    chosen = {_PURPOSE_OF.get(feature) for feature in features or []}
    return [purpose for purpose, feature in LEGACY_FEATURES.items() if feature in (features or []) or purpose in chosen]


def _options(feature: dict, given) -> dict:
    """기능의 선택을 검사하고 기본값을 채운다 (모르는 선택·bool 아닌 값은 FEATURE_OPTION_UNKNOWN,
    ``at_least_one``이 모두 꺼졌으면 FEATURE_OPTION_REQUIRED)"""
    declared = {option["name"]: option for option in feature.get("options") or []}
    given = {} if given is None else given
    if not isinstance(given, dict) or set(given) - set(declared) or any(type(value) is not bool for value in given.values()):
        raise ContractError("FEATURE_OPTION_UNKNOWN")
    chosen = {name: bool(option.get("required")) or given.get(name, option.get("default", False))
              for name, option in declared.items()}
    if feature.get("at_least_one") and not any(chosen[name] for name in feature["at_least_one"]):
        raise ContractError("FEATURE_OPTION_REQUIRED")
    return chosen


def _wanted(permission: dict, options: dict) -> bool:
    """선택에 따라 그 권한이 필요한지 (option은 켜졌을 때만, unless는 꺼졌을 때만)"""
    return ((not permission.get("option") or options.get(permission["option"]) is True)
            and not (permission.get("unless") and options.get(permission["unless"]) is True))


def _included(feature, declared, edition) -> list[str]:
    """그 판에서 함께 켜는 기능(``include_if_supported`` 가운데 그 판에 드는 것)"""
    return [dep for dep in feature.get("include_if_supported", ())
            if _applies(feature, edition) and _applies(declared[dep], edition)]


def _dependencies(feature, declared, edition):
    """화면과 서버가 같은 제품·요금제의 필수 기능을 계산한다(함께 켤 수 있는 것은 ``_suggestions``)."""
    included = [] if feature["id"] in SUGGESTING else _included(feature, declared, edition)
    return list(dict.fromkeys((*feature.get("needs", ()), *included)))


def _suggestions(feature, declared, edition) -> list[str]:
    """그 기능과 함께 켤 수 있는 기능(기본 꺼짐 — 따로 체크해야 켜진다)"""
    return _included(feature, declared, edition) if feature["id"] in SUGGESTING else []


def plan(contract: dict, edition, features, options=None) -> list[dict]:
    """
    체크를 검사하고 기능마다 상태를 정한다: 체크한 것은 SELECTED, 그것이 기대서 켜지는 것은 LOCKED(거슬러 올라간다),
    켜진 기능과 함께 켤 수 있는데(기본 꺼짐) 체크하지 않은 것은 SUGGESTED(``needed_by`` = 그 켜진 기능 — 켜지 않는다),
    그 판이 못 하는 것은 UNSUPPORTED

    Args:
        contract: 연동 계약
        edition: 판 ID
        features: 체크한 기능 ID 목록
        options: {기능 ID: {선택 이름: bool}}

    Returns:
        list[dict]: 계약 순서의 [{id, state, needed_by, options}]

    Raises:
        ContractError: EDITION_UNKNOWN·FEATURE_UNKNOWN·FEATURE_OPTION_UNKNOWN·FEATURE_OPTION_REQUIRED
    """
    if edition not in {e["id"] for e in contract["editions"]}:
        raise ContractError("EDITION_UNKNOWN")
    declared = {feature["id"]: feature for feature in contract["features"]}
    if (not isinstance(features, list) or not features
            or any(not isinstance(item, str) or item not in declared for item in features)):
        raise ContractError("FEATURE_UNKNOWN")
    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - set(declared):
        raise ContractError("FEATURE_OPTION_UNKNOWN")
    rows = {fid: {"id": fid, "state": "SELECTED", "needed_by": []} for fid in dict.fromkeys(features)}
    queue = list(rows)
    while queue:
        fid = queue.pop(0)
        for dep in _dependencies(declared[fid], declared, edition):
            if dep not in rows:
                rows[dep] = {"id": dep, "state": "LOCKED", "needed_by": []}
                queue.append(dep)
            if fid not in rows[dep]["needed_by"]:
                rows[dep]["needed_by"].append(fid)
    for fid in list(rows):
        for dep in _suggestions(declared[fid], declared, edition):
            row = rows.setdefault(dep, {"id": dep, "state": "SUGGESTED", "needed_by": []})
            if row["state"] == "SUGGESTED" and fid not in row["needed_by"]:
                row["needed_by"].append(fid)
    out = []
    for fid, feature in declared.items():
        if fid in rows:
            row = rows[fid]
            row["options"] = _options(feature, options.get(fid))
            if not _applies(feature, edition):
                row["state"] = "UNSUPPORTED"
            out.append(row)
    return out


def _fills(field: dict, edition, supported) -> list[str]:
    """필드 값을 넣을 인증 방식 필드: ``fills``가 없으면 그 필드 자신, 있으면 그 판·지원하는 기능에 드는 것"""
    if "fills" not in field:
        return [field["name"]]
    return [fill["field"] for fill in field["fills"] if _applies(fill, edition) and set(fill["features"]) & set(supported)]


def _slot_fields(slot: dict, edition, supported) -> list[dict]:
    """칸의 필드 가운데 그 판에 들고 넣을 곳이 있는 것"""
    return [field for field in slot.get("fields") or [] if _applies(field, edition) and _fills(field, edition, supported)]


def credential_fields(contract: dict, edition, features, options, given) -> tuple[str, dict]:
    """
    기능으로 만드는 연결 설정이 받는 [연동] 칸 값을 그 칸의 인증 방식 필드로 바꾼다

    Args:
        contract: 연동 계약
        edition: 판 ID
        features: 체크한 기능 ID 목록
        options: {기능 ID: {선택 이름: bool}}
        given: {필드 이름: 값} — 체크한 기능이 쓰는 [연동] 칸의 필드

    Returns:
        tuple: (인증 방식 ID, {인증 방식 필드: 값})

    Raises:
        ContractError: FEATURE_UNSUPPORTED(쓰는 [연동] 칸이 없음), FEATURE_CREDENTIALS_SPLIT(칸들이 다른 인증 방식),
            CREDENTIAL_FIELD_UNKNOWN(그 칸들에 없는 필드)
    """
    result = requirements(contract, edition, features, options)
    supported = [row["id"] for row in result["features"] if row["state"] in ON]
    used = {slot["id"] for slot in result["credentials"] if slot["use"] == "read"}
    slots = [slot for slot in contract["credentials"] if slot["id"] in used]
    if not supported or not slots:
        raise ContractError("FEATURE_UNSUPPORTED")
    methods = {slot.get("method") or slot["id"] for slot in slots}
    if len(methods) > 1:
        raise ContractError("FEATURE_CREDENTIALS_SPLIT")
    fields = {field["name"]: field for slot in slots for field in _slot_fields(slot, edition, supported)}
    given = given if isinstance(given, dict) else {}
    if set(given) - set(fields):
        raise ContractError("CREDENTIAL_FIELD_UNKNOWN")
    method = methods.pop()
    alternates = {name: other for slot in slots for other, names in (slot.get("alternates") or {}).items() for name in names}
    chosen = {alternates[name] for name, value in given.items() if name in alternates and value}
    if len(chosen) > 1:
        raise ContractError("FEATURE_CREDENTIALS_SPLIT")
    method = chosen.pop() if chosen else method
    out = {}
    for name, value in given.items():
        if name in alternates and alternates[name] != method:  # 고르지 않은 방식의 빈 칸
            continue
        for target in _fills(fields[name], edition, supported):
            out[target] = value
    return method, out


def used_fields(contract: dict, edition, features, options=None) -> set[str]:
    """
    켠 기능이 쓰는 인증 방식 필드 이름: 그 기능의 권한이 가리키는 [연동] 칸의 필드(``fills``가 있으면 그 판·기능에 드는 대상 필드)

    Examples:
        used_fields(github, "enterprise_cloud", ["inventory"]) -> {"app_id", "private_key", "token"} (감사를 빼면 audit_token은 없다)
    """
    result = requirements(contract, edition, features, options)
    supported = [row["id"] for row in result["features"] if row["state"] in ON]
    used = {slot["id"] for slot in result["credentials"]}
    return {name for slot in contract["credentials"] if slot["id"] in used
            for field in _slot_fields(slot, edition, supported) for name in _fills(field, edition, supported)}


def mentioned_fields(contract: dict) -> set[str]:
    """계약이 기능에 묶은 인증 방식 필드 이름(어느 판·기능이든): 칸 필드와 그 ``fills`` 대상. 여기 없는 필드는 기능과 상관없이 둔다"""
    return {name for slot in contract["credentials"] for field in slot.get("fields") or []
            for name in ([fill["field"] for fill in field["fills"]] if "fills" in field else [field["name"]])}


def _field_roles(contract: dict, slot: dict, field: dict, edition, supported) -> list[str]:
    """칸 필드 값이 봉인되는 연결 자격 역할(인증 방식 필드의 ``role``, 없으면 ``credential``). 그 칸의 인증 방식에 없는 대상은 뺀다"""
    method = next((m for m in catalog.descriptor(contract["provider"])["auth_methods"]
                   if m["id"] == (slot.get("method") or slot["id"])), {})
    declared = {item["name"]: item for item in method.get("fields") or []}
    return sorted({declared[name].get("role") or "credential" for name in _fills(field, edition, supported) if name in declared})


def requirements(contract: dict, edition, features, options=None) -> dict:
    """
    체크한 기능에 필요한 자격 칸·권한과 다른 서비스·설치에 필요한 것 (저장하지 않는다)

    같은 칸의 같은 권한을 여러 기능이 쓰면 한 줄이고 ``features``에 모두 적는다. 지원하지 않는 기능·함께 켤 수 있는 것(SUGGESTED)으로만
    보인 기능의 칸·권한은 없다. 다른 서비스에 기대는 기능이 없어 ``needs``는 늘 빈 목록이다(응답 모양 유지).

    Args:
        contract: 연동 계약
        edition: 판 ID
        features: 체크한 기능 ID 목록
        options: {기능 ID: {선택 이름: bool}}

    Returns:
        dict: {provider, edition, features, credentials, needs}
    """
    rows = plan(contract, edition, features, options)
    declared = {feature["id"]: feature for feature in contract["features"]}
    gathered = {}
    for row in rows:
        if row["state"] not in ON:
            continue
        for permission in declared[row["id"]].get("permissions") or []:
            if not _applies(permission, edition) or not _wanted(permission, row["options"]):
                continue
            entries = gathered.setdefault(permission["credential"], [])
            conditional = bool(permission.get("when") or permission.get("conditional"))
            entry = next((e for e in entries if e["id"] == permission["id"]), None)
            if entry is None:
                entry = {"id": permission["id"], "label": permission["label"], "label_ko": permission["label_ko"],
                         "features": [], "partial": bool(permission.get("partial")), "conditional": conditional}
                entries.append(entry)
            if row["id"] not in entry["features"]:
                entry["features"].append(row["id"])
            # 한 기능이라도 꼭 필요하면 꼭 필요하다
            entry["partial"] = entry["partial"] and bool(permission.get("partial"))
            entry["conditional"] = entry["conditional"] and conditional
    supported = [row["id"] for row in rows if row["state"] in ON]
    # 필드의 roles: 그 값이 봉인되는 연결 자격 역할 — 저장된 연결을 고칠 때 화면이 "저장됨"을 가른다
    credentials = [{"id": slot["id"], "use": slot["use"], "label": slot["label"], "label_ko": slot["label_ko"],
                    "fields": [{**{k: v for k, v in field.items() if k != "fills"},
                                "roles": _field_roles(contract, slot, field, edition, supported)}
                               for field in _slot_fields(slot, edition, supported)],
                    "permissions": gathered[slot["id"]]}
                   for slot in contract["credentials"] if slot["id"] in gathered and _applies(slot, edition)]
    return {"provider": contract["provider"], "edition": edition, "features": rows, "credentials": credentials, "needs": []}


def feature_results(contract: dict, edition, features, options, blocking, partial=(), checked=None, unsupported=()) -> list[dict]:
    """
    권한 확인이 막는 답을 기능마다 결과 하나로 (통과·부족·지원 안 함·확인 전)

    막는 답은 대상·계획을 아는 권한 확인 쪽이 정한다(그 기능에 꼭 필요한데 GRANTED가 아닌 답 — 대상이 여럿이면 대상마다).
    MISSING이 하나라도 있으면 부족(LACKING), 아니면 그 요금제·구성에 없어 권한을 더 주어도 풀리지 않는 답(detail이 ``unsupported``)이
    있으면 지원 안 함(UNSUPPORTED — 그 답은 unchecked에 남는다), 아니면 남은 막는 답(ERROR·NOT_REPORTED·확인하지 않음)이 있으면
    확인 전(UNCHECKED) — 일시 실패를 부족으로 보이지 않는다. ``feature``가 없는 막는 답(확인이 낡음 등)은 모든 기능에 든다.
    다른 용도에 딸려 도는 기능(GitLab 감사 로그 — 발급 목록 용도)의 자기 권한(descriptor ``feature``)은 그 용도에는 일부만 막는
    권한이어도 그 기능에는 막는 답이다: 그 권한이 막히면 그 기능은 돌지 않는다(통과로 보이지 않는다).

    Args:
        contract: 연동 계약
        edition: 판 ID
        features: 기능 ID 목록(체크한 것과 잠긴 것)
        options: {기능 ID: {선택 이름: bool}}
        blocking: [{feature?, permission?, status, detail?, target_id?}] 기능을 막는 답
        partial: [{feature, purpose?, permission, status, detail?}] 없어도 기능은 도는 권한의 막힌 답
        checked: 권한 확인을 한 기능 ID(None이면 모두) — 밖의 기능은 확인 전
        unsupported: 권한을 더 주어도 풀리지 않는 답의 detail(SaaS·클라우드 모듈 UNSUPPORTED_DETAILS)

    Returns:
        list[dict]: [{feature, status, missing, unchecked, partial}]
    """
    out = []
    for row in plan(contract, edition, features, options):
        if row["state"] == "SUGGESTED":
            continue
        if row["state"] == "UNSUPPORTED":
            out.append({"feature": row["id"], "status": "UNSUPPORTED", "missing": [], "unchecked": [], "partial": []})
            continue
        own = [item for item in partial if item.get("feature") == row["id"] and "purpose" in item
               and LEGACY_FEATURES.get(item["purpose"]) != row["id"]]
        mine = [item for item in blocking if item.get("feature") in (None, row["id"])] + own
        missing = [item for item in mine if item.get("status") == "MISSING"]
        unchecked = [item for item in mine if item.get("status") != "MISSING"]
        unavailable = any(item.get("detail") in unsupported for item in unchecked)
        if checked is not None and row["id"] not in checked and not unchecked:
            unchecked = [{"feature": row["id"], "status": "NOT_REPORTED", "detail": "NOT_CHECKED"}]
        out.append({"feature": row["id"],
                    "status": "LACKING" if missing else "UNSUPPORTED" if unavailable else "UNCHECKED" if unchecked else "PASSED",
                    "missing": missing, "unchecked": unchecked,
                    "partial": [item for item in partial if item.get("feature") == row["id"] and item not in own]})
    return out


def public(provider: str) -> dict:
    """
    카탈로그에 보일 서비스 하나: 판과 기능(지원하는 판·선택) — 칸·권한은 체크한 뒤 requirements가 준다

    Args:
        provider: SaaS·클라우드 ID

    Returns:
        dict: {provider, label, label_ko, category, editions, features}
    """
    item, descriptor = contract(provider), catalog.descriptor(provider)
    edition_ids = [e["id"] for e in item["editions"]]
    declared = {feature["id"]: feature for feature in item["features"]}
    return {"provider": provider, "label": descriptor["label"], "label_ko": descriptor["label_ko"], "category": item["category"],
            "editions": item["editions"],
            "features": [{"id": feature["id"], "label": feature.get("label") or FEATURES[feature["id"]][1],
                          "label_ko": feature.get("label_ko") or FEATURES[feature["id"]][2],
                          **{key: feature[key] for key in ("description", "description_ko", "summary", "summary_ko") if key in feature},
                          "use": FEATURES[feature["id"]][0],
                          "requires": {e: _dependencies(feature, declared, e) for e in edition_ids if _applies(feature, e)},
                          "suggests": {e: _suggestions(feature, declared, e) for e in edition_ids if _applies(feature, e)},
                          "editions": [e for e in edition_ids if _applies(feature, e)], "options": feature.get("options") or [],
                          "at_least_one": feature.get("at_least_one") or []}
                         for feature in item["features"]]}
