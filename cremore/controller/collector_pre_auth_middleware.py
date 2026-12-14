"""Authenticate public collector writes before buffering or parsing their bodies."""

from __future__ import annotations

import re
import uuid

from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from cremore.controller.activity_audit_middleware import machine
from cremore.service import coverage_service, metadata_coverage_service

_COLLECTOR = re.compile(r"^/api/v([12])/coverage/collector/([^/]+)(?:/|$)")
_PREFIXES = ("/api/v1/coverage/collector/", "/api/v2/coverage/collector/")


class CollectorPreAuth:
    """Reject unauthenticated collector requests without reading an attacker supplied body."""

    def __init__(self, app, repo):
        self.app, self.repo = app, repo

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not scope.get("path", "").startswith(_PREFIXES):
            await self.app(scope, receive, send)
            return

        match = _COLLECTOR.match(scope["path"])
        tokens = [value for name, value in scope.get("headers", ()) if name.lower() == b"x-cremore-collector-token"]
        try:
            if match is None or len(tokens) != 1 or not 1 <= len(tokens[0]) <= 1024:
                raise ValueError("invalid collector request")
            connection_id = uuid.UUID(match.group(2))
            token = tokens[0].decode("ascii")
            authorize = coverage_service.authorize_collector if match.group(1) == "1" else metadata_coverage_service.authorize_collector
            row = await run_in_threadpool(authorize, self.repo, connection_id, token)
        except (ValueError, UnicodeError):
            row = None
        except (OSError, SQLAlchemyError):
            # Storage failure is not an authentication verdict; fail closed without reading the body.
            response = JSONResponse({"error": "COLLECTOR_UNAVAILABLE", "detail": "COLLECTOR_UNAVAILABLE"}, status_code=503)
            await response(scope, receive, send)
            return
        if row is None:
            response = JSONResponse({"error": "COLLECTOR_UNAUTHORIZED", "detail": "COLLECTOR_UNAUTHORIZED"}, status_code=401)
            await response(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state["collector_pre_auth"] = (match.group(1), connection_id, token)
        state["audit_principal"] = machine(
            "collector-connection", connection_id, (row.get("spec") or {}).get("name")
        )
        await self.app(scope, receive, send)
