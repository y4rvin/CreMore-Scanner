"""
연결 마법사의 Microsoft Teams(cremore.engine.onboarding) — 테넌트 하나, 판 하나, 기능은 노출 탐지 하나

1. 대상: 디렉터리(테넌트) ID. 인증 전에 받는다(auth_first)
2. 자격: CreMore가 RSA 키와 자체 서명 인증서를 만들어 개인 키는 바로 봉인하고(made_certificate), 앱 등록에 올릴 인증서와 팀에 넣을
   Teams 앱 패키지(매니페스트 1.17 — webApplicationInfo는 그 앱 등록, 리소스별 동의 ChannelMessage.Read.Group·
   ChannelSettings.Read.Group·TeamSettings.Read.Group — https://learn.microsoft.com/en-us/microsoftteams/platform/graph-api/rsc/
   declare-resource-specific-consent-requirements)만 내려받게 한다. 넣는 칸은 앱 등록의 애플리케이션(클라이언트) ID 하나
3. 인증: 인증서로 서명한 client assertion으로 Graph 토큰을 받아 본다(https://learn.microsoft.com/en-us/graph/auth-v2-service)
4. 권한 확인: list_teams(막지 않음 — Team.ReadBasic.All, 팀 목록 한 쪽 — 없으면 계획 칸에 팀 링크를 적는다)와 read_messages(적은
   팀·목록의 팀 가운데 앱이 읽을 수 있는 팀을 찾아 채널 하나의 메시지 한 쪽 — 팀마다 앱을 넣었거나, 모든 팀이면
   ChannelMessage.Read.All·Channel.ReadBasic.All 관리자 동의)
5. 하위 수집: 콘텐츠 원천 teams(테넌트·적은 팀·연결 고급 설정)

Teams는 팀 채널의 메시지 글만 검사한다: 1:1·그룹 채팅과 파일 첨부의 내용은 읽지 않고, Chat.Read.All·Files.Read.All 같은 테넌트
전체 권한을 묻지 않는다.
"""

from __future__ import annotations

import base64
import datetime as _dt
import io
import json
import struct
import uuid
import zipfile
import zlib
from urllib.parse import quote

from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.engine.source.source_option_engine import options_from_plan, plan_fields
from cremore.engine.teams import graph_call_engine as graph
from cremore.engine.teams.team_source_engine import team_ids

EDITION = "cloud"
CERTIFICATE_DAYS = 365
# 권한 확인이 앱이 읽을 수 있는 팀을 찾으며 보는 팀 수 상한(팀마다 요청 둘)
_PROBE_TEAMS = 10
# 팀에 넣을 Teams 앱이 받는 리소스별 동의(앱 전용): 채널 메시지·채널 목록·팀 이름 읽기
RSC_PERMISSIONS = ("ChannelMessage.Read.Group", "ChannelSettings.Read.Group", "TeamSettings.Read.Group")
MANIFEST_VERSION = "1.17"
_ACCENT = (0x2F, 0x5B, 0xEA)
DESCRIPTORS = [{
    "provider": "teams",
    "label": "Microsoft Teams", "label_ko": "Microsoft Teams",
    "category": "saas",
    "editions": [{"id": EDITION, "label": "Microsoft Teams", "label_ko": "Microsoft Teams"}],
    "target": [{"name": "tenant", "label": "Directory (tenant) ID", "label_ko": "디렉터리(테넌트) ID", "kind": "text",
                "required": True, "hint": "00000000-0000-0000-0000-000000000000"}],
    "purposes": {
        "exposure": {
            "feature_label": "Find exposed credentials in channel messages",
            "feature_label_ko": "채널 메시지에서 노출된 키·토큰 찾기",
            "scans": [{"id": "channel_messages", "label": "Channel messages and replies", "label_ko": "채널 메시지·답글",
                       "description": "Messages, replies and card attachments in the channels of the teams you choose. "
                                      "Files attached to messages and 1:1 or group chats are not read.",
                       "description_ko": "고른 팀의 채널 메시지·답글·카드 첨부를 읽습니다. 메시지에 첨부한 파일과 1:1·그룹 채팅은 "
                                         "읽지 않습니다."}],
            "permissions": [
                {"id": "read_messages",
                 "label": "Read channel messages (the CreMore Teams app in each team, or ChannelMessage.Read.All and "
                          "Channel.ReadBasic.All for every team)",
                 "label_ko": "채널 메시지 읽기(팀마다 CreMore Teams 앱 추가, 또는 모든 팀이면 ChannelMessage.Read.All·"
                             "Channel.ReadBasic.All)"},
                {"id": "list_teams", "label": "List teams (Team.ReadBasic.All — without it, paste team links below)",
                 "label_ko": "팀 목록 읽기(Team.ReadBasic.All — 없으면 아래에 팀 링크를 넣습니다)", "required": False}],
            "plan": [
                {"name": "team_ids", "kind": "list", "item_kind": "text",
                 "label": "Team links or team IDs (one per line, only without Team.ReadBasic.All)",
                 "label_ko": "팀 링크 또는 팀 ID(한 줄에 하나 — Team.ReadBasic.All이 없을 때만)",
                 "description": "In Teams, choose ••• next to the team, then Get link to team, and paste the link.",
                 "description_ko": "Teams에서 팀 옆 ••• › 팀 링크 받기를 눌러 나온 링크를 그대로 붙여 넣습니다."},
                *(field for field in plan_fields() if field["name"] == "max_file_mib")]}},
    "auth_methods": [{"id": "made_certificate", "label": "App registration with a certificate CreMore makes",
                      "label_ko": "앱 등록(CreMore가 만든 인증서)", "auth_first": {"context": ["tenant"]},
                      "renewal": "AUTOMATIC", "generated": True, "purposes": ["exposure"],
                      "fields": [{"name": "client_id", "label": "Application (client) ID", "label_ko": "애플리케이션(클라이언트) ID",
                                  "kind": "text", "public": True}]}],
}]


class OnboardingValueError(ValueError):
    """온보딩 입력을 받아들일 수 없음(오류 코드)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def target(provider, edition, values):
    """
    연결 대상: 소문자 테넌트 ID

    Raises:
        OnboardingValueError: TEAMS_TENANT_ID_INVALID

    Examples:
        ("teams", "cloud", {"tenant": " 9F0C…-… "}) -> {"tenant": "9f0c…-…"}
    """
    tenant = str(values.get("tenant") or "").strip().lower()
    if not graph.GUID.fullmatch(tenant):
        raise OnboardingValueError("TEAMS_TENANT_ID_INVALID")
    return {"tenant": tenant}


# 인증 전 맥락도 테넌트 검사만 필요하므로 target을 그대로 쓴다
auth_context = target


def _client_id(fields) -> str:
    client_id = str(fields.get("client_id") or "").strip().lower()
    if not graph.GUID.fullmatch(client_id):
        raise OnboardingValueError("TEAMS_CLIENT_ID_INVALID")
    return client_id


def credential(provider, method, fields):
    """
    저장된 값(클라이언트 ID + 개인 키·인증서 PEM)을 다시 자격으로 — 새로 넣는 길은 generate다

    Raises:
        OnboardingValueError: TEAMS_CLIENT_ID_INVALID·TEAMS_CERTIFICATE_INVALID
    """
    client_id = _client_id(fields)
    try:
        graph.signing_material(str(fields.get("private_key") or ""))
    except ValueError:
        raise OnboardingValueError("TEAMS_CERTIFICATE_INVALID") from None
    return {"credential": {"client_id": client_id, "private_key": str(fields["private_key"])}}


def _png(size: int, pixel) -> bytes:
    """RGBA PNG 한 장(pixel(x, y) -> 4바이트)"""
    rows = b"".join(b"\x00" + b"".join(pixel(x, y) for x in range(size)) for y in range(size))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def app_package(client_id: str, website: str) -> bytes:
    """
    팀에 넣을 Teams 앱 패키지(zip — manifest.json·색 아이콘 192px·윤곽 아이콘 32px). 앱 ID는 클라이언트 ID에서 정해져 다시 만들어도
    같은 앱이다(관리 센터에 다시 올리면 새 판)

    Args:
        client_id: 앱 등록의 클라이언트 ID(webApplicationInfo.id — 리소스별 동의가 이 앱 등록에 주어진다)
        website: 개발자 주소 칸에 넣을 https 주소(이 설치의 콘솔)

    Returns:
        bytes: zip
    """
    white, clear, accent = b"\xff\xff\xff\xff", b"\x00\x00\x00\x00", bytes(_ACCENT) + b"\xff"
    manifest = {
        "$schema": f"https://developer.microsoft.com/json-schemas/teams/v{MANIFEST_VERSION}/MicrosoftTeams.schema.json",
        "manifestVersion": MANIFEST_VERSION, "version": "1.0.0",
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "cremore-teams-app:" + client_id)),
        "developer": {"name": "CreMore", "websiteUrl": website, "privacyUrl": website, "termsOfUseUrl": website},
        "name": {"short": "CreMore scan", "full": "CreMore exposed secret scan"},
        "description": {"short": "Reads this team's channel messages to find exposed secrets.",
                        "full": "Lets CreMore read the channel messages of this team to find secrets written in them. "
                                "It never posts, and it does not read files or chats."},
        "icons": {"color": "color.png", "outline": "outline.png"},
        "accentColor": "#" + bytes(_ACCENT).hex().upper(),
        "defaultInstallScope": "team",
        "webApplicationInfo": {"id": client_id, "resource": "https://RscBasedStoreApp"},
        "authorization": {"permissions": {"resourceSpecific": [{"name": name, "type": "Application"} for name in RSC_PERMISSIONS]}},
    }
    files = {"manifest.json": json.dumps(manifest, indent=2).encode(),
             "color.png": _png(192, lambda x, y: white if 64 <= x < 128 and 64 <= y < 128 else accent),
             "outline.png": _png(32, lambda x, y: white if x in (4, 5, 26, 27) or y in (4, 5, 26, 27) else clear)}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():  # 날짜를 고정해 같은 클라이언트 ID면 같은 파일이다
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
    return out.getvalue()


def generate(provider, method, fields, target):
    """
    앱 등록에 올릴 RSA 2048 키와 자체 서명 인증서(CERTIFICATE_DAYS일), 팀에 넣을 Teams 앱 패키지를 만듦

    개인 키는 봉인하고 인증서·지문·만료·앱 패키지(base64 zip)만 보여 준다.

    Returns:
        tuple: ({"credential": {"client_id", "private_key"(키 + 인증서)}},
                {"certificate", "thumbprint", "expires_at", "created_at", "app_package"})
    """
    from cremore.config import public_host

    client_id = _client_id(fields)
    private, certificate, public = graph.make_certificate(CERTIFICATE_DAYS)
    website = f"https://{public_host()}" if public_host() else "https://localhost"
    made = {**public, "created_at": _dt.datetime.now(_dt.UTC).isoformat(),
            "app_package": base64.b64encode(app_package(client_id, website)).decode("ascii")}
    return {"credential": {"client_id": client_id, "private_key": graph.bundle(private, certificate)}}, made


def _token(connection, secrets, client):
    pair = secrets.get("credential") or {}
    return graph.GraphToken(client, tenant=connection["target"]["tenant"], client_id=pair.get("client_id"),
                            private_key=pair.get("private_key"))


def authenticate(connection, secrets, context):
    """
    앱 등록으로 로그인만 해 봄(팀·메시지는 읽지 않는다)

    Returns:
        dict: {"status": "GRANTED", "subject": 테넌트 ID}, 거절이면 MISSING·닿지 않으면 ERROR와 그 코드
    """
    client = context.http_client()
    try:
        _token(connection, secrets, client).header()
    except CollectorError as exc:
        if exc.code == "TEAMS_UNREACHABLE":
            return {"status": "ERROR", "detail": "TEAMS_UNREACHABLE"}
        return {"status": "MISSING", "detail": "TEAMS_CERTIFICATE_INVALID" if exc.code == "TEAMS_CERTIFICATE_INVALID"
                else "TEAMS_TOKEN_REFUSED"}
    finally:
        client.close()
    return {"status": "GRANTED", "subject": connection["target"]["tenant"]}


def discover(connection, secrets, context):
    """
    연결 대상 후보: 입력한 테넌트 하나

    Returns:
        tuple: ([{"target", "label"}], "COMPLETE")
    """
    selected = {"tenant": connection["target"]["tenant"]}
    return [{"target": selected, "label": selected["tenant"]}], "COMPLETE"


def _readable(client, token, team) -> bool:
    """앱이 그 팀의 채널 메시지를 읽을 수 있는가(채널 목록 → 첫 채널의 메시지 한 쪽)"""
    base = f"/v1.0/teams/{team}/channels"
    response = graph.get(client, token, base, params={"$select": "id"})
    try:
        channels = (response.json().get("value") or []) if response.status_code == 200 else []
    except (ValueError, AttributeError):
        channels = []
    channel = next((c["id"] for c in channels if isinstance(c, dict) and isinstance(c.get("id"), str) and c["id"]), None)
    if channel is None:
        return False
    return graph.get(client, token, f"{base}/{quote(channel, safe=':@.')}/messages", params={"$top": "1"}).status_code == 200


def check(connection, purpose, secrets, context):
    """
    노출 탐지 권한 확인: list_teams(팀 목록 한 쪽 — 막지 않음)와 read_messages(적은 팀·목록의 팀 가운데 앱이 읽을 수 있는 팀 하나)

    Returns:
        list[dict]: 권한 확인 항목
    """
    plan = (connection.get("checks") or {}).get("requested_plans", {}).get(purpose, (connection.get("plans") or {}).get(purpose) or {})
    try:
        typed = team_ids(plan.get("team_ids"))
    except ValueError:
        return [{"permission": "read_messages", "status": "MISSING", "detail": "TEAMS_TEAM_ID_INVALID"},
                {"permission": "list_teams", "status": "NOT_REPORTED"}]
    client = context.http_client()
    token = _token(connection, secrets, client)
    try:
        listing = graph.get(client, token, "/v1.0/teams", params={"$top": str(_PROBE_TEAMS), "$select": "id"})
        try:
            rows = (listing.json().get("value") or []) if listing.status_code == 200 else []
        except (ValueError, AttributeError):
            rows = []
        listed = [t["id"].lower() for t in rows if isinstance(t, dict) and isinstance(t.get("id"), str) and graph.GUID.fullmatch(t["id"])]
        teams = list(dict.fromkeys(typed + listed))[:_PROBE_TEAMS]
        readable = any(_readable(client, token, team) for team in teams)
    except CollectorError as exc:
        if exc.code == "TEAMS_UNREACHABLE":
            return [{"permission": "read_messages", "status": "ERROR", "detail": "TEAMS_UNREACHABLE"},
                    {"permission": "list_teams", "status": "ERROR", "detail": "TEAMS_UNREACHABLE"}]
        detail = "TEAMS_CERTIFICATE_INVALID" if exc.code == "TEAMS_CERTIFICATE_INVALID" else "TEAMS_TOKEN_REFUSED"
        return [{"permission": "read_messages", "status": "MISSING", "detail": detail},
                {"permission": "list_teams", "status": "MISSING", "detail": detail}]
    finally:
        client.close()
    listed_row = ({"permission": "list_teams", "status": "GRANTED"} if listing.status_code == 200
                  else {"permission": "list_teams", "status": "MISSING", "detail": "TEAMS_TEAM_LIST_DENIED"})
    if readable:
        return [{"permission": "read_messages", "status": "GRANTED"}, listed_row]
    if not teams:
        return [{"permission": "read_messages", "status": "MISSING", "detail": "TEAMS_NO_TEAMS"}, listed_row]
    return [{"permission": "read_messages", "status": "MISSING", "detail": "TEAMS_APP_NOT_ADDED"}, listed_row]


def children(connection, purpose, plan):
    """
    하위 수집: 콘텐츠 원천 teams 하나

    Returns:
        list[dict]: 하위 수집 정의
    """
    from cremore.engine.teams.team_source_engine import SOURCE_TYPE

    tenant = (connection.get("target") or {}).get("tenant")
    try:
        typed = team_ids((plan or {}).get("team_ids"))
    except ValueError:
        raise OnboardingValueError("TEAMS_TEAM_ID_INVALID") from None
    options = options_from_plan(plan)
    config = {"tenant": tenant, **({"team_ids": typed} if typed else {}), **({"options": options} if options else {})}
    return [{"kind": "content", "purpose": "exposure", "source_type": SOURCE_TYPE,
             "name": f"Microsoft Teams · {tenant}" if tenant else "Microsoft Teams", "config": config,
             "secret_slots": {"secret_ref": "credential"}}]
