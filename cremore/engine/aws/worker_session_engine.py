"""
작업자 S3 읽기에 쓰는 계정 고정 client와 그 자격증명 확인

작업마다 승인된 계정 하나를 고정하며 payload의 역할 필드는 믿지 않는다. 콘텐츠 요청마다 계정 접근 확인을 다시 하고,
신원 증명은 FRESH_IDENTITY_SECONDS마다 새로 한다. 확인이 실패하면 스트리밍 응답 읽기도 멈춘다.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from contextlib import suppress

from cremore.config import AWS_FRESH_IDENTITY_SECONDS as FRESH_IDENTITY_SECONDS
from cremore.config import AWS_RECENT_PROOF_SECONDS as RECENT_PROOF_SECONDS
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.aws.readonly_operation_checker import readonly_client
from cremore.engine.aws.scanner_identity_engine import AwsLoginRequiredError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


class ContentSessions:
    """
    실행 중인 작업마다 승인된 계정 하나를 고정(payload의 역할 필드는 믿지 않는다)

    ``require_access``는 플랫폼의 트랜잭션 전용 권한 확인이다. fencing된 쓰기는 이미 있는 고정을 확인할 수는 있지만
    세션을 새로 만들거나 신원·자격증명 I/O를 할 수는 없다. 고정은 작업마다 버린다.
    """

    def __init__(self, sessions, require_access, *, clock=time.monotonic):
        self.sessions, self.require_access = sessions, require_access
        self._clock = clock
        self._jobs = {}

    @staticmethod
    def _key(job):
        return job.id if job.id is not None else id(job)

    def _account_id(self, job, repo):
        """작업의 AWS 계정 ID(등록된 연결·계정과 맞는지 확인), AWS 작업이 아니면 None"""
        p = job.payload or {}
        roots = [r for r in p.get("roots") or [] if r.get("resource_type") in ("S3_BUCKET", "EC2_SERVERS")]
        if not (job.kind == "s3" or (job.kind == "scope" and (p.get("connection_kind") == "aws" or roots))
                or (job.kind in ("catalog-refresh", "credential-check") and p.get("provider") == "aws")):
            return None
        account_id = str(p.get("account_id") or "")
        cid = job.connection_id or p.get("connection_id")
        if cid:
            try:
                cid = uuid.UUID(str(cid))
            except ValueError:
                logger.debug("_account_id: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise aws_access.AccessBlockedError("ACCOUNT_NOT_CONNECTED") from None
            if p.get("connection_kind") == "aws" or (job.kind == "s3" and repo.get_aws_account(cid) is not None):
                account = repo.get_aws_account(cid)
                registered_id = account.account_id if account else ""
            else:
                connection = repo.get_connection(cid)
                registered_id = (connection.config or {}).get("account_id", "") if connection and connection.provider == "aws" else ""
            if not registered_id:
                raise aws_access.AccessBlockedError("ACCOUNT_NOT_CONNECTED")
            if account_id != registered_id:
                raise aws_access.AccessBlockedError("ACCOUNT_MISMATCH")
        if not account_id:
            raise aws_access.AccessBlockedError("ACCOUNT_OWNER_UNKNOWN")
        if any(r.get("account_id") and r["account_id"] != account_id for r in roots):
            raise aws_access.AccessBlockedError("ACCOUNT_MISMATCH")
        # 서버 루트 ID는 "<계정>/<리전>"이다
        if any(r["resource_type"] == "EC2_SERVERS" and str(r.get("provider_resource_id") or "").partition("/")[0] != account_id
               for r in roots):
            raise aws_access.AccessBlockedError("ACCOUNT_MISMATCH")
        return account_id

    def require_current(self, job, repo=None):
        """
        작업의 계정 접근이 지금도 유효한지 확인

        repo가 없으면 콘텐츠 요청 전 확인으로, 고정을 만들고(첫 호출) 때가 되면 신원을 새로 증명한다. repo가
        있으면(lease 트랜잭션 안의 쓰기) 이미 있는 고정만 확인한다.

        Args:
            job: 작업
            repo: lease 트랜잭션에 묶인 저장소 (없으면 콘텐츠 요청 전 확인)

        Raises:
            AccessBlockedError: 계정을 모르거나 다르거나 접근이 바뀌었을 때, 트랜잭션 안인데 고정이 없을 때
                (AWS_SESSION_UNAVAILABLE)
            AwsLoginRequiredError: AWS 로그인이 필요할 때
        """
        account_id = self._account_id(job, repo if repo is not None else self.sessions.repo)
        if account_id is None:
            return
        key = self._key(job)
        owner = self._jobs.get(key)
        if owner is None:
            if repo is not None:
                raise aws_access.AccessBlockedError("AWS_SESSION_UNAVAILABLE")
            owner = self._jobs[key] = _Account(self.sessions, account_id, clock=self._clock)
        if owner.account_id != account_id:
            owner.deny("ACCOUNT_MISMATCH")
        if repo is None:
            owner.current()
        else:
            owner.check_error()
            self.require_access(repo, account_id, owner.pin, self.sessions.settings)

    def client(self, job, service, region, *, endpoint=None):
        """
        작업의 계정에 고정된 읽기 전용 client

        Args:
            job: 작업
            service: 서비스 이름 (예: 's3')
            region: 리전
            endpoint: S3 주소 인자(AccountSession.client와 같다, 없으면 SDK 기본 주소)

        Returns:
            ReadOnlyClient: 호출마다 계정 접근을 확인하는 client

        Raises:
            AccessBlockedError: 계정을 모르거나 접근이 바뀌었을 때
        """
        self.require_current(job)
        owner = self._jobs.get(self._key(job))
        if owner is None:
            raise aws_access.AccessBlockedError("ACCOUNT_OWNER_UNKNOWN")
        return readonly_client(_Client(owner, service, region, endpoint), service)

    def server_client(self, job, service, region):
        """
        작업의 계정에 고정된 서버 검사 역할 client(따로 켜는 EC2 서버 안 키 검사)

        스캐너 세션과 같은 계정 접근 확인을 호출마다 거치고, 스캐너 세션에서 계정의 서버 검사 역할로 넘겨받은 세션을 쓴다.

        Args:
            job: 작업
            service: 서비스 이름('ssm'·'ec2'·'s3')
            region: 리전

        Returns:
            ReadOnlyClient: SERVER_SCAN_OPERATIONS만 부르는 client

        Raises:
            AccessBlockedError: 계정을 모르거나 접근이 바뀌었을 때, 서버 검사 역할을 넘겨받지 못할 때
        """
        from cremore.engine.aws.readonly_operation_checker import SERVER_SCAN_OPERATIONS

        self.require_current(job)
        owner = self._jobs.get(self._key(job))
        if owner is None:
            raise aws_access.AccessBlockedError("ACCOUNT_OWNER_UNKNOWN")
        owner.label = str(job.id or "run")[:36]
        return readonly_client(_ServerClient(owner, service, region), service, SERVER_SCAN_OPERATIONS, owner.account_id)

    def release(self, job):
        """
        작업이 끝나면 계정 고정을 버림

        Args:
            job: 작업
        """
        self._jobs.pop(self._key(job), None)


class _Account:
    """작업 하나의 계정 권한 확인(그 스캔의 읽기 스레드가 함께 쓴다)"""

    def __init__(self, sessions, account_id, *, clock=time.monotonic):
        self.sessions, self.account_id = sessions, account_id
        self.pin = None
        self.error = None
        self._clock = clock
        self._fresh_at = None
        self._credentials = None
        self._server = None
        self.label = "run"
        self._lock = threading.Lock()

    def server_session(self):
        """
        이 계정의 서버 검사 역할 세션(만료 여유 전까지 다시 쓴다)

        Returns:
            AccountSession: via가 SERVER_SCAN_ROLE인 세션

        Raises:
            AccessBlockedError: 계정 접근이 막혔거나 서버 검사 역할을 넘겨받지 못할 때
        """
        from cremore.config import AWS_SESSION_CACHE_MARGIN

        self.current()
        with self._lock:
            session = self._server
            if session is None or session.credentials["Expiration"] - AWS_SESSION_CACHE_MARGIN <= self.sessions.now():
                session = self._server = self.sessions.server_scanner(self.account_id, self.label)
            return session

    def fresh_due(self) -> bool:
        """
        이번 확인에서 신원을 다시 증명할지: 처음은 늘, 그 뒤는 FRESH_IDENTITY_SECONDS마다

        잠금 안에서 차지하므로 동시에 읽는 스레드가 각자가 아니라 한 번만 조회한다.

        Returns:
            bool: 다시 증명해야 하면 True
        """
        with self._lock:
            now = self._clock()
            if self._fresh_at is not None and now - self._fresh_at < FRESH_IDENTITY_SECONDS:
                return False
            self._fresh_at = now
            return True

    def current(self):
        """콘텐츠 요청 전 확인: 때가 되면 신원을 새로 증명한다"""
        self._checked(self.fresh_due())

    def _proof_older_than(self, seconds) -> bool:
        """마지막 증명이 없거나 seconds보다 오래됐는지"""
        with self._lock:
            return self._fresh_at is None or self._clock() - self._fresh_at >= seconds

    def _checked(self, fresh):
        """check를 돌려 신원 증명 시각을 맞춤 (끝나지 않은 증명은 증명으로 치지 않는다)"""
        try:
            self.check(fresh=fresh)
        except BaseException:
            logger.warning("_checked: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if fresh:
                with self._lock:
                    self._fresh_at = None  # 끝나지 않은 증명은 증명으로 치지 않는다
            raise
        if fresh:
            with self._lock:
                self._fresh_at = self._clock()

    def deny(self, code):
        """
        거절 사유를 기록하고 바로 예외로 올림

        Args:
            code: 사유 코드 (예: ACCOUNT_MISMATCH)

        Raises:
            AwsLoginRequiredError: 사유가 AWS_LOGIN_REQUIRED일 때
            AccessBlockedError: 그 밖의 사유일 때
        """
        self.error = code
        self.check_error()

    def check_error(self):
        """
        기록된 거절 사유가 있으면 예외로 올림

        Raises:
            AwsLoginRequiredError: 사유가 AWS_LOGIN_REQUIRED일 때
            AccessBlockedError: 그 밖의 사유가 있을 때
        """
        if self.error == "AWS_LOGIN_REQUIRED":
            raise AwsLoginRequiredError()
        if self.error:
            raise aws_access.AccessBlockedError(self.error)

    def check(self, *, fresh=True):
        """
        계정 접근 거절 사유와, 고정한 확인 키가 바뀌지 않았는지 확인

        Args:
            fresh: True면 실행 신원도 새로 조회한다

        Raises:
            AwsLoginRequiredError: AWS 로그인이 필요할 때
            AccessBlockedError: 거절 사유가 있거나 고정한 확인 키가 바뀌었을 때
        """
        self.check_error()
        code, account, approved = self.sessions.refusal(self.account_id, aws_access.SCANNER, fresh=fresh)
        if code:
            self.deny(code)
        pin = aws_access.validation_key(account, aws_access.SCANNER, approved["revision"])
        if self.pin is not None and self.pin != pin:
            self.deny("AWS_ACCESS_REVISION_CHANGED")
        self.pin = pin

    def open(self):
        """
        고정한 계정의 읽기 전용 세션을 열어 돌려줌

        Returns:
            AccountSession: 확인을 통과한 세션 (새 자격증명이면 요청 전에 다시 확인한다)

        Raises:
            AwsLoginRequiredError: AWS 로그인이 필요할 때
            AccessBlockedError: 계정 접근이 막혔거나 확인 키가 바뀌었을 때
        """
        self.current()
        try:
            # 세션을 열 때도 발급·재사용 전에 지금 상태로 같은 거절 확인을 한다
            session = self.sessions.open(self.account_id, aws_access.SCANNER)
        except AwsLoginRequiredError:
            logger.debug("open: operation could not complete", exc_info=True, extra=STACK_ONLY)
            self.deny("AWS_LOGIN_REQUIRED")
        except aws_access.AccessBlockedError as exc:
            logger.debug("open: operation could not complete", exc_info=True, extra=STACK_ONLY)
            self.deny(exc.code)
        if session.pin != self.pin:
            self.deny("AWS_ACCESS_REVISION_CHANGED")
        # 자격증명을 새로 받은 뒤에는 콘텐츠 요청 전에 다시 확인한다: 발급은 작업자 신원으로 AWS를 부르는데, 그 신원이
        # 마지막 증명 뒤 바뀌었을 수 있고(증명이 몇 초 전이 아니면 여기서 다시 증명한다) 그사이 권한도 바뀌었을 수
        # 있다. 재사용하거나 주변(실행 신원) 자격증명은 open() 안의 거절 확인 뒤로 호출이 없었다
        if session.credentials is not None and session.credentials is not self._credentials:
            self._checked(self._proof_older_than(RECENT_PROOF_SECONDS))
            self._credentials = session.credentials
        return session


class _Client:
    """계정 고정을 거쳐 호출마다 접근을 확인하는 SDK client 대리자(S3는 ExpectedBucketOwner를 강제한다)"""

    def __init__(self, owner, service, region, endpoint=None):
        self.owner, self.service, self.region, self.endpoint = owner, service, region, endpoint
        self._credentials = self._client = None
        self._lock = threading.Lock()

    def _current(self):
        session = self.owner.open()
        # 읽기 스레드가 이 client를 함께 쓴다. 자격증명이 바뀌면 그중 하나가 새 client를 만든다
        with self._lock:
            if self._client is None or self._credentials is not session.credentials:
                self._client = session.client(self.service, self.region,
                                              **({"endpoint": self.endpoint} if self.endpoint else {}))
                self._credentials = session.credentials
            return self._client

    def __getattr__(self, operation):
        def call(*args, **kwargs):
            if self.service == "s3" and "Bucket" in kwargs:
                if kwargs.get("ExpectedBucketOwner", self.owner.account_id) != self.owner.account_id:
                    self.owner.deny("ACCOUNT_MISMATCH")
                kwargs["ExpectedBucketOwner"] = self.owner.account_id
            result = getattr(self._current(), operation)(*args, **kwargs)
            body = result.get("Body") if isinstance(result, dict) else None
            try:
                self.owner.check(fresh=False)
            except Exception:
                logger.warning("call: operation could not complete", exc_info=True, extra=STACK_ONLY)
                if body is not None:
                    with suppress(Exception):
                        body.close()
                raise
            if body is not None:
                result = {**result, "Body": _Body(body, self.owner)}
            return result
        return call

    def get_paginator(self, operation):
        """
        확인을 거치는 paginator

        Args:
            operation: 작업 이름 (예: list_objects_v2)

        Returns:
            Paginator: 쪽마다 계정 접근을 확인하는 botocore paginator
        """
        from botocore.paginate import Paginator

        template = self._current().get_paginator(operation)
        # botocore의 토큰·한도 동작은 그대로 두되, 쪽마다 paginator를 만든 SDK client가 아니라 확인을 거치는 우리
        # 메서드로 묶는다
        return Paginator(getattr(self, operation), template._pagination_cfg, template._model)

    def can_paginate(self, operation):
        """
        작업이 쪽 나눔을 지원하는지

        Args:
            operation: 작업 이름

        Returns:
            bool: SDK client의 can_paginate 결과
        """
        return self._current().can_paginate(operation)


class _ServerClient(_Client):
    """서버 검사 역할 세션으로 부르는 SDK client 대리자(호출마다 계정 접근 확인, S3는 ExpectedBucketOwner 강제)"""

    def _current(self):
        session = self.owner.server_session()
        with self._lock:
            if self._client is None or self._credentials is not session.credentials:
                self._client = session.client(self.service, self.region)
                self._credentials = session.credentials
            return self._client


class _Body:
    """권한을 잃으면 읽기를 멈추는 스트리밍 응답 본문"""

    def __init__(self, body, owner):
        self.body, self.owner = body, owner

    def read(self, *args, **kwargs):
        """
        접근을 확인하며 본문을 읽음 (권한을 잃었으면 읽기 전후에 예외)

        Args:
            *args: 본문 read에 그대로 넘김
            **kwargs: 본문 read에 그대로 넘김

        Returns:
            bytes: 읽은 바이트
        """
        self.owner.check(fresh=False)
        result = self.body.read(*args, **kwargs)
        self.owner.check(fresh=False)
        return result

    def close(self):
        """본문을 닫음"""
        self.body.close()
