"""
앱에 넣도록 만든 공개용 키 표시(탐지·신뢰도·위험도는 바꾸지 않는다)

1. Mapbox `pk.` 토큰: 서비스 문서가 공개용으로 정한 모양이다(같은 줄에 mapbox가 있을 때)
2. Firebase 설정의 Google API 키: 모양이 Gemini 키와 같아, 놓인 자리가 Firebase 설정일 때만 표시한다
   - 파일 이름 google-services.json·GoogleService-Info.plist
   - 값 바로 앞 이름표가 current_key·API_KEY·apiKey·google_api_key이고 가까이에 Firebase 설정 값이 있을 때
3. 앱·웹 페이지에 넣도록 문서가 안내한 자리
   - 규칙 전체가 그런 자리인 것: Kakao 앱 키(SDK 초기화·URL 스킴), 네이버 지도 Client ID(스크립트·매니페스트·plist),
     토스페이먼츠 ck/gck 클라이언트 키
   - 값 바로 앞이 SDK의 웹·앱 설정 칸인 것: HERE 지도 JS 플랫폼, TomTom 지도 SDK 설정, AppsFlyer SDK dev key
4. 애매하면 표시하지 않는다(비밀로 남는다)

근거: https://firebase.google.com/docs/projects/api-keys , https://docs.mapbox.com/help/dive-deeper/access-tokens/ ,
https://docs.tomtom.com/maps-sdk-js/guides/security/where-your-api-key-runs , https://docs.here.com/indoor-map/docs/concepts ,
https://developers.kakao.com/docs/ko/javascript/getting-started ,
https://navermaps.github.io/maps.js.ncp/docs/tutorial-2-Getting-Started.html ,
https://docs.tosspayments.com/reference/using-api/api-keys ,
https://support.appsflyer.com/hc/en-us/articles/37139123425809-Dev-Key-management
"""

from __future__ import annotations

import re

FIELD = "public_client_key"
MAPBOX = "mapbox_public_token"
FIREBASE = "firebase_config"
KAKAO = "kakao_app_key"
NAVER_MAPS = "naver_maps_client_id"
TOSS_PAYMENTS = "tosspayments_client_key"
HERE = "here_browser_key"
TOMTOM = "tomtom_browser_key"
APPSFLYER = "appsflyer_dev_key"
# Mapbox 공개 토큰(pk.)과 Google API 키의 모양(가져온 규칙 mapbox-api-token·gcp-api-key와 같다)
_MAPBOX_PUBLIC = re.compile(rb"(?i)pk\.[a-z0-9]{60}\.[a-z0-9]{22}")
_GOOGLE_KEY = re.compile(rb"AIza[\w-]{35}")
_FIREBASE_FILES = frozenset({"google-services.json", "googleservice-info.plist"})
# 이름표는 낱말 전체만 본다: GEMINI_API_KEY·MAPS_API_KEY는 Firebase 이름표가 아니다
_LABEL = re.compile(rb"(?<![A-Za-z0-9_])(?:current_key|API_KEY|apiKey|google_api_key)(?![A-Za-z0-9_])")
# 이름표와 값 사이에 올 수 있는 표기(JSON·JS 객체·plist·Android 문자열 자원)
_BETWEEN = re.compile(rb"</key>|<string>|translatable=\"(?:true|false)\"")
_ALNUM = re.compile(rb"[A-Za-z0-9]")
_MARKERS = (b"firebaseapp.com", b"firebaseio.com", b"firebasestorage.app", b"messagingSenderId",
            b"GCM_SENDER_ID", b"project_number", b"gcm_defaultSenderId", b"GOOGLE_APP_ID", b"mobilesdk_app_id")
_NEAR = 1024
_LABEL_REACH = 96
# 규칙의 모든 자리가 앱·웹 페이지에 넣는 키인 것
_BY_RULE = {"kakao-app-key-context-v1": KAKAO, "naver-maps-client-id-context-v1": NAVER_MAPS,
            "toss-payments-client-key-v1": TOSS_PAYMENTS}
# 값 바로 앞이 SDK의 웹·앱 설정 칸인 것(서버 쪽 변수·API 주소의 같은 키는 표시하지 않는다)
_PLACES = (
    (HERE, re.compile(rb"H\.service\.Platform\(\s{0,16}\{\s{0,64}(?i:apikey)[\"']?\s{0,16}:\s{0,16}[\"']\Z")),
    (TOMTOM, re.compile(rb"TomTomConfig\.instance\.put\(\s{0,16}\{\s{0,64}apiKey[\"']?\s{0,16}:\s{0,16}[\"']\Z")),
    (APPSFLYER, re.compile(rb"(?:appsFlyerDevKey\s{0,16}=\s{0,16}@?|setAppsFlyerDevKey:\s{0,16}@?"
                           rb"|AppsFlyerLib\.getInstance\(\)\.init\(\s{0,16}"
                           rb"|initSdk\(\s{0,16}\{[^{}]{0,256}?devKey[\"']?\s{0,16}:\s{0,16})[\"']\Z")),
)
_PLACE_REACH = 320


def annotate(detection, data: bytes, path: str) -> None:
    """
    공개용 키면 `extra_safe_data["public_client_key"]`에 이유 코드를 남김(아니면 아무것도 하지 않는다)

    Args:
        detection: 다듬은 탐지 결과 하나 (start_byte·end_byte는 data 안의 위치)
        data: 그 결과를 찾은 입력 바이트
        path: 입력의 위치(배포물 안이면 항목 경로)
    """
    # 어느 규칙이 찾았든(SaaS 규칙·가져온 규칙·일반 키 규칙) 원문에서 찾은 값의 모양과 자리로만 본다
    start, end = detection.start_byte, detection.end_byte
    if detection.span_kind != "exact" or start is None or end is None or not 0 <= start <= end <= len(data):
        return
    value = data[start:end]
    if _MAPBOX_PUBLIC.fullmatch(value) and b"mapbox" in _line(data, start, end).lower():
        detection.extra_safe_data[FIELD] = MAPBOX
    elif _GOOGLE_KEY.fullmatch(value) and firebase_context(data, start, end, path):
        detection.extra_safe_data[FIELD] = FIREBASE
    elif (reason := _BY_RULE.get(detection.extra_safe_data.get("catalog_id"))) is not None:
        detection.extra_safe_data[FIELD] = reason
    else:
        before = data[max(0, start - _PLACE_REACH):start]
        reason = next((reason for reason, place in _PLACES if place.search(before)), None)
        if reason is not None:
            detection.extra_safe_data[FIELD] = reason


def _line(data: bytes, start: int, end: int) -> bytes:
    """값이 든 줄"""
    stop = data.find(b"\n", end)
    return data[data.rfind(b"\n", 0, start) + 1:stop if stop >= 0 else len(data)]


def firebase_context(data: bytes, start, end, path: str) -> bool:
    """
    Google API 키가 Firebase 설정 자리에 있는지

    Args:
        data: 입력 바이트
        start: 값의 시작 위치 (None이면 위치를 모름)
        end: 값의 끝 위치
        path: 입력 위치

    Returns:
        bool: Firebase 설정 파일이거나, 바로 앞 이름표와 가까운 Firebase 설정 값이 함께 있으면 True

    Examples:
        b'"current_key": "AIza..."' + b'"project_number": "1"' -> True
        b'GEMINI_API_KEY = "AIza..."' -> False
    """
    name = path.replace("\\", "/").rsplit("!/", 1)[-1].rsplit("/", 1)[-1].lower()
    if name in _FIREBASE_FILES:
        return True
    if start is None or end is None or not 0 <= start <= end <= len(data):
        return False
    before = data[max(0, start - _LABEL_REACH):start]
    labels = list(_LABEL.finditer(before))
    if not labels:
        return False
    # 마지막 이름표와 값 사이에는 따옴표·구분 기호와 알려진 표기만 있어야 한다(다른 이름표의 값이 아니다)
    if _ALNUM.search(_BETWEEN.sub(b"", before[labels[-1].end():])):
        return False
    near = data[max(0, start - _NEAR):end + _NEAR]
    return any(marker in near for marker in _MARKERS)
