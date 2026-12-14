"""SaaS·클라우드 콘텐츠 수집기 조립에 함께 쓰는 한도"""

from cremore.config import COLLECTOR_MAX_OBJECT_BYTES as DEFAULT_MAX_OBJECT_BYTES

# 설치 파일 크기 상한(installation_settings — 관리자가 화면에서 고름, 다시 시작 없이 다음 수집기부터). 기본보다 낮추는 값은 없다
MAX_OBJECT_MIB_KEY = "collector_max_object_mib"
MAX_OBJECT_MIB_CHOICES = (DEFAULT_MAX_OBJECT_BYTES >> 20, 100, 256)


def object_limit(value):
    """
    객체 하나의 크기 상한

    Args:
        value: 작업이 정한 상한 (없으면 None)

    Returns:
        int: 그 값, None이면 COLLECTOR_MAX_OBJECT_BYTES
    """
    if value is None:
        return DEFAULT_MAX_OBJECT_BYTES
    return value


def installation_mib(repo) -> int:
    """
    설치 파일 크기 상한(MiB): 관리자가 고른 값, 고른 적 없거나 고를 수 없는 값이면 기본(50)

    Args:
        repo: 저장소 (installation_settings를 읽는다)

    Returns:
        int: MAX_OBJECT_MIB_CHOICES 가운데 하나
    """
    mib = ((repo.get_setting(MAX_OBJECT_MIB_KEY) or {}).get("value") or {}).get("mib")
    return mib if type(mib) is int and mib in MAX_OBJECT_MIB_CHOICES else MAX_OBJECT_MIB_CHOICES[0]
