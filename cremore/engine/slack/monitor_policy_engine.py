"""Slack 처리·저장·발송에 공통인 감시 세대 정책.

1. 현재 연결의 봇·워크스페이스를 확인한다.
2. 감시 ON과 같은 설정 세대인지 판별한다.
"""

from cremore.engine.slack import monitor_setting_engine as setup


def active(repo, value, version, channel_id=None):
    """봇·전역 정책과 해당 채널의 연속 ON 구간이 여전히 유효한지 판별한다.

    Args:
        repo: 현재 설정을 읽을 저장소.
        value: 검사 중인 감시 설정.
        version: 수신 시점 설정 세대.
        channel_id: 메시지 채널. 생략하면 수신기 자체의 현재 세대를 엄격히 확인한다.

    Returns:
        bool: ON이며 같은 봇·워크스페이스·정책·채널 ON 구간에 속하는지.
    """
    live = setup.current_connection(repo)
    generation = value["version"] == version
    if channel_id is not None:
        floor = max(value.get("policy_version", value["version"]),
                    value.get("channel_versions", {}).get(channel_id, value["version"]))
        generation = channel_id in value["channels"] and floor <= version <= value["version"]
    return (value["enabled"] and generation
            and value.get("team_id") == live.get("team_id") and value.get("bot_id") == live.get("bot_id"))
