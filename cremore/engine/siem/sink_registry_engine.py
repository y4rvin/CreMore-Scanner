"""
설치된 출력 어댑터를 찾고, 명시적으로 설정한 어댑터만 import한다
"""

import logging
import re
from importlib import import_module
from importlib.metadata import entry_points

from cremore.engine.siem.sink_contract_model import SinkProvider
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "cremore.siem_sinks"
_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_BUILTINS = {
    "jsonl": "cremore.engine.siem.sinks.jsonl_sink",
    "http_json": "cremore.engine.siem.sinks.http_json_sink",
    "splunk_hec": "cremore.engine.siem.sinks.splunk_hec_sink",
    "logscale": "cremore.engine.siem.sinks.logscale_sink",
    "syslog_tls": "cremore.engine.siem.sinks.syslog_tls_sink",
    "slack_alerts": "cremore.engine.siem.sinks.slack_alert_sink",
}


def providers() -> dict:
    """
    내장 출력과 설치된 출력 플러그인 목록 (패키지 메타데이터만 읽으며 플러그인 코드는 실행하지 않는다)

    Returns:
        dict: 출력 ID -> 내장 모듈 이름 또는 entry point

    Raises:
        ValueError: SIEM_PLUGIN_ID_INVALID·SIEM_PLUGIN_ID_DUPLICATE
    """
    result = dict(_BUILTINS)
    for entry in entry_points(group=ENTRY_POINT_GROUP):
        if not _ID.fullmatch(entry.name):
            raise ValueError("SIEM_PLUGIN_ID_INVALID")
        if entry.name in result:
            raise ValueError("SIEM_PLUGIN_ID_DUPLICATE")
        result[entry.name] = entry
    return result


def load_provider(identifier: str, *, allow_plugins: tuple[str, ...] = ()) -> SinkProvider:
    """
    출력 SaaS·클라우드 하나를 불러오고 계약을 확인

    내장 출력이 아니면 allow_plugins에 명시한 플러그인만 불러온다.

    Args:
        identifier: 출력 ID (예: 'splunk_hec')
        allow_plugins: 켜도 되는 플러그인 ID

    Returns:
        SinkProvider: 출력 SaaS·클라우드

    Raises:
        ValueError: SIEM_PROVIDER_UNAVAILABLE·SIEM_PLUGIN_NOT_ENABLED·SIEM_PLUGIN_LOAD_FAILED·
            SIEM_PLUGIN_CONTRACT_INCOMPATIBLE
    """
    registered = providers()
    if identifier not in registered:
        raise ValueError("SIEM_PROVIDER_UNAVAILABLE")
    if identifier not in _BUILTINS and identifier not in allow_plugins:
        raise ValueError("SIEM_PLUGIN_NOT_ENABLED")
    try:
        provider = (import_module(registered[identifier]).PROVIDER
                    if identifier in _BUILTINS else registered[identifier].load())
    except Exception:
        logger.debug("load_provider: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ValueError("SIEM_PLUGIN_LOAD_FAILED") from None
    if (not isinstance(provider, SinkProvider) or provider.id != identifier
            or type(provider.api_version) is not int or provider.api_version != 1
            or not isinstance(provider.event_schema_versions, tuple)
            or 1 not in provider.event_schema_versions
            or any(type(version) is not int or version < 1 for version in provider.event_schema_versions)
            or not callable(provider.build)):
        raise ValueError("SIEM_PLUGIN_CONTRACT_INCOMPATIBLE")
    return provider
