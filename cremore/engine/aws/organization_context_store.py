"""
접근 승인과 따로 저장하는 예산 안의 Organizations 구조(OU 경로)

끝까지 마친 순회만 이전 OU 사실을 바꾼다. 실패하면 이전 사실을 두고 PARTIAL과 사유를 남긴다.
"""

from __future__ import annotations

import logging
from copy import deepcopy
from datetime import UTC, datetime

from cremore.config import AWS_ORG_CONTEXT_MAX_ITEMS as MAX_ITEMS
from cremore.config import AWS_ORG_CONTEXT_MAX_REQUESTS as MAX_REQUESTS
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SUMMARY_KEY = "aws-organization-context"
ACCOUNT_PREFIX = "aws-account-context:"


class ContextLimitError(ValueError):
    """맥락 읽기 예산(요청·항목·깊이)을 넘음(AWS_CONTEXT_BUDGET_EXCEEDED)"""

    code = "AWS_CONTEXT_BUDGET_EXCEEDED"


class Reader:
    """요청·항목 수 예산 안에서 Organizations·Control Tower를 읽는 도우미(요청마다 check를 먼저 부른다)"""

    def __init__(self, client, check=None):
        self.client, self.check, self.requests, self.items = client, check or (lambda: None), 0, 0

    def call(self, operation, **kwargs):
        """
        요청 예산을 하나 쓰고 작업을 부름

        Args:
            operation: client 작업 이름 (예: 'describe_organization')
            **kwargs: 작업 인자

        Returns:
            dict: SaaS·클라우드 응답

        Raises:
            ContextLimitError: 요청 예산을 넘을 때
        """
        self.check()
        self.requests += 1
        if self.requests > MAX_REQUESTS:
            raise ContextLimitError()
        return getattr(self.client, operation)(**kwargs)

    def pages(self, operation, key, **kwargs):
        """
        쪽을 넘기며 항목을 하나씩 돌려줌

        Args:
            operation: 목록 작업 이름 (예: 'list_roots')
            key: 응답에서 항목 목록 필드 (예: 'Roots')
            **kwargs: 작업 인자

        Returns:
            Iterator[dict]: 항목

        Raises:
            ContextLimitError: 항목·요청 예산을 넘을 때
            TypeError·ValueError: 응답 모양이 잘못됐거나 쪽 cursor가 반복될 때
        """
        token, seen = None, set()
        # Organizations는 NextToken, Control Tower는 nextToken을 쓴다
        token_key = "nextToken" if operation in ("list_baselines", "list_enabled_baselines") else "NextToken"
        while True:
            page = self.call(operation, **kwargs, **({token_key: token} if token else {}))
            rows = page.get(key, [])
            if not isinstance(rows, list):
                raise TypeError("AWS_CONTEXT_INVALID_RESPONSE")
            self.items += len(rows)
            if self.items > MAX_ITEMS:
                raise ContextLimitError()
            yield from rows
            token = page.get(token_key)
            if not token:
                return
            if not isinstance(token, str) or len(token) > 8192 or token in seen:
                raise ValueError("AWS_CONTEXT_PAGINATION_CYCLE")
            seen.add(token)


def account_context(repo, account_id):
    """
    계정 하나의 저장된 조직·Control Tower 맥락

    Args:
        repo: 저장소
        account_id: AWS 계정 ID (12자리)

    Returns:
        dict: organization·control_tower 구획 (없으면 NOT_COLLECTED 기본값, 사본을 돌려준다)
    """
    value = deepcopy((repo.get_setting(ACCOUNT_PREFIX + account_id) or {}).get("value") or {})
    value.setdefault("organization", {"status": "NOT_COLLECTED", "path": []})
    value.setdefault("control_tower", {"status": "NOT_COLLECTED", "account_status": "UNKNOWN"})
    return value


def put_account_context(repo, account_id, section, value):
    """
    계정 맥락의 구획 하나를 계정 잠금 안에서 바꿔 저장

    Args:
        repo: 저장소
        account_id: AWS 계정 ID (12자리)
        section: 구획 이름 ('organization'·'control_tower')
        value: 새 구획 값
    """
    from cremore.engine.store.settings_store import locked_settings

    with locked_settings(repo, account_id=account_id) as bound:
        current = account_context(bound, account_id)
        current[section] = value
        bound.put_setting(ACCOUNT_PREFIX + account_id, current, "aws-discovery")


def refresh_org_context(repo, org_client, *, check=None, now=None):
    """
    조직을 루트부터 순회해 계정마다 OU 경로를 저장

    끝까지 마친 순회만 이전 OU 사실을 바꾼다. 실패는 숨기지 않고 PARTIAL과 사유로 남긴다.

    Args:
        repo: 저장소
        org_client: Organizations client
        check: 요청마다 부르는 확인 함수
        now: 기록 시각 (없으면 지금)

    Returns:
        dict: 요약(status·organization_id·management_account_id·last_successful_at·reason)
    """
    now = (now or datetime.now(UTC)).isoformat()
    reader = Reader(org_client, check)
    previous = (repo.get_setting(SUMMARY_KEY) or {}).get("value") or {}
    try:
        organization = reader.call("describe_organization")["Organization"]
        organization_id = str(organization["Id"])[:64]
        management_id = str(organization.get("ManagementAccountId") or organization.get("MasterAccountId") or "")
        roots = list(reader.pages("list_roots", "Roots"))
        if not roots:
            raise ValueError("AWS_ORGANIZATION_ROOT_MISSING")
        stack = [(root, []) for root in roots]
        seen, account_paths = set(), {}
        while stack:
            node, ancestors = stack.pop()
            node_id = str(node["Id"])
            if node_id in seen:
                raise ValueError("AWS_ORGANIZATION_TREE_CYCLE")
            seen.add(node_id)
            path = [*ancestors, {"id": node_id[:128], "name": str(node.get("Name") or node_id)[:256]}]
            if len(path) > 100:
                raise ContextLimitError()
            for account in reader.pages("list_accounts_for_parent", "Accounts", ParentId=node_id):
                aid = str(account["Id"])
                if aid in account_paths:
                    raise ValueError("AWS_ORGANIZATION_PARENT_CONFLICT")
                account_paths[aid] = path
            stack.extend((ou, path) for ou in reader.pages(
                "list_organizational_units_for_parent", "OrganizationalUnits", ParentId=node_id))
        summary = {"status": "COMPLETE", "organization_id": organization_id,
                   "management_account_id": management_id, "last_successful_at": now, "reason": None}
        for account in repo.list_aws_accounts():
            path = account_paths.get(account.account_id, [])
            put_account_context(repo, account.account_id, "organization", {**summary,
                                "parent_id": path[-1]["id"] if path else None, "path": path})
    except Exception as exc:  # 선택 메타데이터로 소속을 지어내지 않는다
        logger.debug("refresh_org_context: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        summary = {**previous, "status": "PARTIAL", "reason": error_code(exc)}
        for account in repo.list_aws_accounts():
            old = account_context(repo, account.account_id)["organization"]
            put_account_context(repo, account.account_id, "organization",
                                {**old, "status": "PARTIAL", "reason": error_code(exc)})
    repo.put_setting(SUMMARY_KEY, summary, "aws-discovery")
    return summary
