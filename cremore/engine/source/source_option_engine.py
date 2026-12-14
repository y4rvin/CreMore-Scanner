"""
콘텐츠 수집원 공통 연결 고급 설정: 서술자 계획 칸 ↔ 소스 설정 options ↔ 수집기 값

칸은 고르기만 한다(choice — 값은 글자). 기본은 지금 동작이고, 기본과 다른 칸만 소스 설정 ``options``에 싣는다
(options_from_plan). 수집기를 만들 때 read_options로 다시 검사해 쓴다:
- parallel: 연결 안에서 한 번에 읽는 수(0 = 수집원 기본값)
- requests_per_second: 속도 상한(0 = 제한 없음 — 수집원 기본 간격만)
- max_file_mib: 파일 크기 상한(0 = 설치 상한). 설치 상한보다 크게 고를 수 없다(작은 쪽)
- include_snippets_wikis: GitLab 스니펫·위키도 읽기(기본 1 = 켬, 0 = 끔 — 칸은 GitLab 서술자에만)
"""

from __future__ import annotations

PARALLEL = (1, 2, 4, 8, 16)
REQUESTS_PER_SECOND = (20, 10, 5, 1)
FILE_MIB = (25, 10, 5, 1)
OPTION_DEFAULTS = {"parallel": "0", "requests_per_second": "0", "max_file_mib": "0", "include_snippets_wikis": "1"}
_ALLOWED = {"parallel": PARALLEL, "requests_per_second": REQUESTS_PER_SECOND, "max_file_mib": FILE_MIB,
            "include_snippets_wikis": (0,)}
SNIPPETS_WIKIS_FIELD = {
    "name": "include_snippets_wikis", "kind": "choice", "default": "1", "label": "Snippets and wikis",
    "label_ko": "스니펫·위키",
    "options": [{"id": "1", "label": "Scan project snippets and wikis too", "label_ko": "프로젝트 스니펫·위키도 검사"},
                {"id": "0", "label": "Repository files only (finds less)", "label_ko": "저장소 파일만(찾는 것이 줄어듭니다)"}]}


def _option(option_id, label, label_ko):
    return {"id": option_id, "label": label, "label_ko": label_ko}


def plan_fields() -> list[dict]:
    """
    노출 탐지 용도의 계획 칸 셋(동시 읽기·속도 상한·파일 크기 상한). 작게 고르면 찾는 것이 줄어드는 값은 이름에 그렇게 적는다

    Returns:
        list[dict]: 서술자 plan 칸
    """
    return [
        {"name": "parallel", "kind": "choice", "default": "0", "label": "Files read at the same time",
         "label_ko": "동시 읽기",
         "options": [_option("0", "Default", "기본값"), *(_option(str(n), f"{n} at a time", f"{n}개씩") for n in PARALLEL)]},
        {"name": "requests_per_second", "kind": "choice", "default": "0", "label": "Speed limit", "label_ko": "속도 상한",
         "description": "Lower it to reduce load on your server during working hours.",
         "description_ko": "업무 시간에 서버 부담을 줄이려면 낮춥니다.",
         "options": [_option("0", "No limit", "제한 없음"),
                     *(_option(str(n), f"{n} requests per second", f"초당 요청 {n}개") for n in REQUESTS_PER_SECOND)]},
        {"name": "max_file_mib", "kind": "choice", "default": "0", "label": "File size limit", "label_ko": "파일 크기 상한",
         "options": [_option("0", "Installation limit", "설치 상한"),
                     *(_option(str(n), f"{n} MiB (finds less)", f"{n} MiB(찾는 것이 줄어듭니다)") for n in FILE_MIB)]},
    ]


def options_from_plan(plan) -> dict:
    """
    계획 값을 소스 설정 options로(기본과 다른 칸만)

    Examples:
        options_from_plan({"parallel": "4", "requests_per_second": "0"}) -> {"parallel": 4}
    """
    plan = plan or {}
    return {key: int(plan[key]) for key, default in OPTION_DEFAULTS.items()
            if str(plan.get(key) or default) != default}


def snippets_and_wikis(options) -> bool:
    """GitLab 스니펫·위키를 읽을지(끈 연결만 거짓)"""
    return read_options(options).get("include_snippets_wikis", 1) != 0


def read_options(options) -> dict:
    """
    소스 설정 options 검사(validate_config와 수집기 만들기가 함께 쓴다). 모르는 키·고를 수 없는 값은 ValueError

    Returns:
        dict: 그 options(없으면 빈 dict)
    """
    if options is None:
        return {}
    if not isinstance(options, dict) or set(options) - set(_ALLOWED):
        raise ValueError("unknown source option")
    for key, value in options.items():
        if type(value) is not int or value not in _ALLOWED[key]:
            raise ValueError(f"source option {key} is not one of the choices")
    return options


def read_concurrency(default: int, options) -> int:
    """연결 안 동시 읽기: 고른 값, 없으면 수집원 기본값"""
    return read_options(options).get("parallel") or default


def request_interval(default: float, options) -> float:
    """요청 간격(초): 수집원 기본 간격과 속도 상한의 간격 가운데 긴 쪽"""
    rate = read_options(options).get("requests_per_second")
    return max(default, 1.0 / rate) if rate else default


def object_bytes(limit: int, options) -> int:
    """파일 크기 상한(바이트): 설치 상한과 고른 상한 가운데 작은 쪽"""
    mib = read_options(options).get("max_file_mib")
    return min(limit, mib << 20) if mib else limit
