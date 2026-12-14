"""AWS 수집의 기능·일정 허용 조건.

1. 연결 소유자의 기능 상태를 읽는다.
2. 수집 일정의 활성 여부를 확인한다.
"""

def scheduled_refusal(repo, spec):
    """
    일정으로 넣은 수집을 지금 계속해도 되는지 다시 확인

    실행·checkpoint 때 부른다. 대기 중인 일정은 권한이 아니다.

    Args:
        repo: 저장소
        spec: ConnectionSpec

    Returns:
        str | None: 거절 코드 (예: 'AWS_INVENTORY_AUTOMATION_DISABLED'), 계속해도 되면 None
    """
    if code := feature_refusal(repo, spec):
        return code
    # 연결의 주기만 본다. 값 읽기 역할도 AWS 스택 승인·연결의 값 읽기 켬·주기로 정기 실행한다
    return None if spec.schedule_minutes else "AWS_INVENTORY_AUTOMATION_DISABLED"


def _feature_enabled(repo, account_id, purpose):
    """AWS 연결에서 계정의 그 용도(inventory)가 켜져 있는지(등록되지 않은 계정은 True)"""
    from cremore.engine.onboarding.connection_store import child_feature_enabled

    account = next((row for row in repo.list_aws_accounts() if row.account_id == account_id), None)
    return account is None or child_feature_enabled(repo, "aws", account.id, purpose)


def feature_refusal(repo, spec):
    """
    SaaS·클라우드 연결에서 이 수집의 기능(인벤토리)이 중지됐는지

    Args:
        repo: 저장소
        spec: ConnectionSpec

    Returns:
        str | None: 중지됐으면 'PROVIDER_FEATURE_PAUSED', 아니면 None
    """
    return None if _feature_enabled(repo, spec.account_id, "inventory") else "PROVIDER_FEATURE_PAUSED"
