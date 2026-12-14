"""
GitHub 저장소에서 어떤 커밋 이후 바뀐 것 (변경 피드, cremore.service.change_feed_service)

1. 브랜치 head를 조건부 요청 하나로 읽음
    1-1. cursor는 "<sha> <ETag>"다. 예전 피드의 "<sha>"만 있는 cursor도 조건 없이 그대로 쓴다
    1-2. 304면 head가 움직이지 않은 것이다. GitHub는 이를 rate limit에 세지 않고, 이번 확인은 여기서 끝난다
2. head가 움직였으면 compare API로 바뀐 파일과 옛 커밋이 아직 조상인지 봄
    2-1. ahead는 fast-forward, diverged·behind는 다시 쓴 이력, 404는 옛 커밋이 사라진 것(정리된 force push)이다
    2-2. GitHub는 compare에 파일을 최대 300개까지만 나열하므로 그만큼 긴 목록은 "모름"으로 읽는다. 그러면 검사가
         트리를 나열하고, 탐지 캐시가 이미 검사한 SHA의 blob을 모두 건너뛴다

피드는 작업자의 제어 루프에서 돌므로 rate limit cooldown을 기다리지 않는다. 검사와 같은 속도를 지키지만(보통 순서는
한 번까지 기다린다), cooldown이 자격증명을 묶고 있거나 자기 요청이 rate limit을 만나면(그래도 모든 검사의 cooldown은
시작된다) 그 root의 확인은 곧바로 SOURCE_RATE_LIMITED로, 바쁜 서버(502/503/504)는 SOURCE_UNAVAILABLE로 실패한다.
cursor는 그대로 두고 다음 확인 때 다시 묻는다.

[조건부 요청](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api#use-conditional-requests-if-appropriate),
[두 커밋 비교](https://docs.github.com/en/rest/commits/commits#compare-two-commits)
"""

from __future__ import annotations

import logging
import re
from urllib.parse import quote

from cremore.config import (
    GITHUB_API_URL,
    GITHUB_API_VERSION,
)
from cremore.engine.collector.change_contract_engine import Changes, pushed, reread
from cremore.engine.collector.collector_base_engine import (
    RATE_LIMITED,
    UNAVAILABLE,
    CollectorError,
    NoWaitPacer,
    run_stop,
)
from cremore.engine.github.app_auth_engine import resolve_github_token
from cremore.engine.github.http_request_engine import bounded_request
from cremore.engine.github.repository_collector_sync import fetch_json, github_pacer
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_SHA = re.compile(r"[0-9a-f]{40}")
# GitHub가 보내는 모양의 entity tag(weak 또는 strong, 따옴표 포함). 그 밖의 값은 남기지 않는다
_ETAG = re.compile(r'(?:W/)?"[\x21\x23-\x7e]{1,200}"')
COMPARE_FILE_LIMIT = 300


def _headers(payload):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
    token = resolve_github_token(payload.get("token", ""))
    if token:
        headers["Authorization"] = "Bearer " + token
    return headers


def _status(label):
    return int(label.split()[1]) if label.startswith("HTTP ") and label.split()[1].isdigit() else None


def _head(client, url, headers, etag, consume, pacer):
    """head 커밋과 ETag, etag가 아직 그 커밋을 가리키면(HTTP 304) head는 None"""
    try:
        response = bounded_request(client, "GET", url, headers={**headers, "If-None-Match": etag} if etag else headers,
                                   retry_429=True, before_attempt=consume, pacer=pacer)
    except Exception as exc:  # 주입된 SaaS·클라우드 클라이언트마다 예외 종류가 다르다
        logger.warning("_head: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if run_stop(exc) or getattr(exc, "code", None) in (RATE_LIMITED, UNAVAILABLE):
            raise
        raise CollectorError("GITHUB_HEAD_UNAVAILABLE", error_code(exc)) from None
    status = getattr(response, "status_code", 200)
    if status == 304 and etag:
        return None, etag
    try:
        commit = response.json() if status == 200 else None
    except ValueError:
        logger.debug("_head: operation could not complete", exc_info=True, extra=STACK_ONLY)
        commit = None
    head = commit.get("sha") if isinstance(commit, dict) else None
    if not isinstance(head, str) or not _SHA.fullmatch(head):
        raise CollectorError("GITHUB_HEAD_UNAVAILABLE", f"HTTP {status}" if status != 200 else "INVALID_COMMIT")
    tag = (getattr(response, "headers", None) or {}).get("etag")
    return head, tag if isinstance(tag, str) and _ETAG.fullmatch(tag) else ""


def changes_since(payload, root, cursor, *, http_client, request_budget):
    """
    승인한 저장소 root 하나에서 cursor 이후 바뀐 경로를 읽음

    Args:
        payload: 자격증명이 풀린 작업 payload (token·base_url)
        root: 범위의 root (provider_resource_id 'owner/repo', ref)
        cursor: 지난 확인의 "<sha> <ETag>" (처음이면 빈 값)
        http_client: HTTP 클라이언트를 만드는 함수
        request_budget: 공통 요청 예산

    Returns:
        Changes: 새 head cursor와 바뀐 경로, 경로를 알 수 없으면 paths=None과 사유
    """
    owner, _, repo = root["provider_resource_id"].partition("/")
    base = (payload.get("base_url") or GITHUB_API_URL).rstrip("/") + "/repos/" + quote(owner, safe="") + "/" \
        + quote(repo, safe="")
    client, headers = http_client(), _headers(payload)
    # 이 자격증명의 검사 속도를 따르되, 제어 루프에서 cooldown을 기다리지는 않는다
    pacer = NoWaitPacer(github_pacer(base, payload.get("token", "")))

    def get(route):
        body, label = fetch_json(client, base + route, headers, before_attempt=request_budget.consume, pacer=pacer)
        return body, label

    # 1. 브랜치 head를 조건부 요청으로 읽음. 예전 피드의 cursor는 sha뿐이며 조건 없이 묻는다
    since, _, etag = (cursor or "").partition(" ")
    if not _SHA.fullmatch(since) or not _ETAG.fullmatch(etag):
        etag = ""
    branch = (root.get("ref") or "HEAD").removeprefix("refs/heads/")
    if branch == "HEAD":
        info, label = get("")
        if not isinstance(info, dict) or not isinstance(info.get("default_branch"), str):
            raise CollectorError("GITHUB_REPOSITORY_UNAVAILABLE", label)
        branch = info["default_branch"]
    head, tag = _head(client, base + "/commits/" + quote(branch, safe=""), headers, etag, request_budget.consume, pacer)
    if head is None:
        return Changes(head=cursor)  # 304: head가 움직이지 않았다. 더 묻지 않는다
    current = head + " " + tag if tag else head
    if not cursor or since == head:
        return Changes(head=current)
    # 2. 바뀐 파일과 옛 커밋이 아직 조상인지 (compare API)
    compare, label = get("/compare/" + quote(since, safe="") + "..." + head)
    if compare is None:
        if _status(label) == 404:
            return Changes(head=current, paths=None, rewritten=True, reason="GITHUB_BASE_COMMIT_MISSING")
        raise CollectorError("GITHUB_COMPARE_UNAVAILABLE", label)
    if not isinstance(compare, dict) or compare.get("status") not in ("ahead", "identical", "diverged", "behind"):
        raise CollectorError("GITHUB_COMPARE_MALFORMED")
    if compare["status"] in ("diverged", "behind"):
        return Changes(head=current, paths=None, rewritten=True, reason="GITHUB_HISTORY_REWRITTEN")
    files = compare.get("files") or []
    if not isinstance(files, list):
        raise CollectorError("GITHUB_COMPARE_MALFORMED")
    if len(files) >= COMPARE_FILE_LIMIT:
        return Changes(head=current, paths=None, reason="GITHUB_COMPARE_FILE_LIMIT")
    paths, removals = [], False
    for item in files:
        name = item.get("filename") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name:
            raise CollectorError("GITHUB_COMPARE_MALFORMED")
        paths.append(name)
        if item.get("status") in ("removed", "renamed"):
            removals = True
            if isinstance(item.get("previous_filename"), str) and item["previous_filename"]:
                paths.append(item["previous_filename"])
    return Changes(head=current, paths=paths, removals=removals)


def queue_changes(body, attributes, roots):
    """
    고객이 자기 큐로 중계한 push webhook을 root 다시 읽기로 바꿈 (cremore.service.trigger_service)

    push는 커밋을 최대 2,048개까지만 나열하므로 파일 목록을 믿지 않는다. push에서는 어느 저장소·브랜치가 움직였는지와
    강제 push인지만 쓴다. 범위 밖 저장소면 CollectorError(EVENT_OUT_OF_SCOPE)를 올린다.
    [push](https://docs.github.com/en/webhooks/webhook-events-and-payloads#push)

    Args:
        body: webhook 본문
        attributes: 큐 메시지 속성 (쓰지 않는다)
        roots: 범위의 root 목록

    Returns:
        dict | None: push 본문이 아니면 None, 삭제됐거나 root가 읽는 브랜치가 아니면 빈 dict, 아니면 reread 결과
    """
    if not (isinstance(body, dict) and isinstance(body.get("repository"), dict) and "pusher" in body
            and isinstance(body.get("ref"), str) and "after" in body):
        return None
    name = body["repository"].get("full_name")
    root = next((r for r in roots if isinstance(name, str) and r["provider_resource_id"].lower() == name.lower()), None)
    if root is None:
        raise CollectorError("EVENT_OUT_OF_SCOPE")
    if body.get("deleted") or not pushed(root, body["ref"], body["repository"].get("default_branch")):
        return {}
    return reread(root, body.get("after"), rewritten=body.get("forced"), reason="GITHUB_PUSH")
