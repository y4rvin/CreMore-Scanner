"""Small network-free regression tests for public input and outbound credential boundaries."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import unittest
import uuid
import zipfile
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from cremore.controller.collector_pre_auth_middleware import CollectorPreAuth
from cremore.engine.collector.range_stream_sync import RangeStream
from cremore.engine.detection.company_host_verifier_engine import DatabaseLogin
from cremore.engine.detection.verifier_engine import VerificationState, VerifierConfig
from cremore.engine.extraction.artifact_engine import (
    DEFAULT_LIMITS,
    ArtifactSizeLimitError,
    read_artifact,
    spool,
)
from cremore.engine.model.domain_model import CustomRule
from cremore.engine.notion.page_collector_sync import NotionCollector
from cremore.engine.slack import receiver_setting_engine as slack_receiver
from cremore.service import artifact_upload_service, rule_service
from cremore.service.artifact_scan_service import ArtifactScan
from cremore.service.artifact_upload_service import Upload
from cremore.service.rule_service import _present_rule
from cremore.service.service_error import ServiceError
from cremore.service.task_finalization_service import _finish_succeeded
from cremore.utils.http_client import HTTPDestinationBlockedError, pinned_request


class DatabaseDestinationTests(unittest.TestCase):
    def test_unapproved_cloud_host_never_gets_password(self):
        called = []

        def connect(**kwargs):
            called.append(kwargs)
            raise AssertionError("network authentication must not start")

        result = DatabaseLogin().verify(
            secret="sample-password", identifier="", config=VerifierConfig(enabled=True, intrusive=True,
                allowed_hosts=frozenset({"db.owner.neon.tech:5432"})),
            context={"db_scheme": "postgresql", "db_host": "db.attacker.neon.tech", "db_port": "5432"},
            connect_pg=connect,
        )
        self.assertEqual(result.state, VerificationState.UNSUPPORTED)
        self.assertEqual(result.error_code, "HOST_NOT_ALLOWED")
        self.assertEqual(called, [])

    def test_approved_exact_destination_still_checks_automatically(self):
        called = []

        @contextmanager
        def connect(**kwargs):
            called.append(kwargs)
            yield None

        result = DatabaseLogin().verify(
            secret="sample-password", identifier="", config=VerifierConfig(enabled=True, intrusive=True,
                allowed_hosts=frozenset({"db.owner.neon.tech:5432"})),
            context={"db_scheme": "postgresql", "db_host": "db.owner.neon.tech", "db_port": "5432"},
            connect_pg=connect,
        )
        self.assertEqual(result.state, VerificationState.VERIFIED)
        self.assertEqual(result.called_host, "db.owner.neon.tech:5432")
        self.assertEqual(len(called), 1)
        self.assertEqual(called[0]["host"], "db.owner.neon.tech")
        self.assertEqual(called[0]["sslmode"], "require")


class PinnedAttachmentTests(unittest.TestCase):
    def test_private_dns_is_rejected_before_request(self):
        called = []

        def handler(request):
            called.append(request)
            return httpx.Response(200, content=b"data")

        with httpx.Client(transport=httpx.MockTransport(handler)) as client, patch(
            "cremore.utils.network_addresses.addresses_of", return_value={"10.0.0.3"}
        ), self.assertRaises(HTTPDestinationBlockedError):
            pinned_request("GET", "https://files.example.test/file", client=client)
        self.assertEqual(called, [])

    def test_public_ip_is_pinned_with_original_tls_name_and_no_redirect(self):
        seen = []

        def handler(request):
            seen.append(request)
            return httpx.Response(302, headers={"Location": "https://127.0.0.1/private"})

        with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client, patch(
            "cremore.utils.network_addresses.addresses_of", return_value={"8.8.8.8"}
        ):
            response = pinned_request("GET", "https://files.example.test/file", client=client)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].url.host, "8.8.8.8")
        self.assertEqual(seen[0].headers["host"], "files.example.test")
        self.assertEqual(seen[0].extensions["sni_hostname"], "files.example.test")

    def test_notion_records_a_safe_block_reason_and_hostname(self):
        class NoWait:
            def acquire(self):
                pass

        collector = NotionCollector(object(), "test-token", rate_limiter=NoWait())
        address = "https://files.example.test/download?token=secret-query"
        with patch("cremore.engine.notion.page_collector_sync.pinned_request",
                   side_effect=HTTPDestinationBlockedError("DESTINATION_ADDRESS_BLOCKED")):
            _, data, complete, _ = collector._read_attachment({"id": "page-id"}, {"url": address, "part": "file"})
        self.assertIsNone(data)
        self.assertFalse(complete)
        self.assertEqual(collector.failure_reasons, {"NOTION_ATTACHMENT_ADDRESS_BLOCKED": 1})
        self.assertEqual(collector.blocked_attachment_hosts, {"files.example.test"})
        self.assertNotIn("secret-query", repr(collector.blocked_attachment_hosts))


class RuleResponseTests(unittest.TestCase):
    def test_fixed_auth_values_do_not_appear_in_rule_response(self):
        rule = CustomRule(name="example", pattern="demo_[A-Za-z0-9]{24}", verification={
            "url": "https://api.example.test/secret-path?token=secret-query", "method": "POST",
            "place": "basic", "basic_user": "fixed-user", "basic_password": "fixed-password",
            "headers": [{"name": "X-Internal-Token", "value": "fixed-header"}],
            "active": [200], "auth_failed": [401],
        })
        shown = json.dumps(_present_rule(rule))
        for secret in ("secret-path", "secret-query", "fixed-user", "fixed-password", "fixed-header"):
            self.assertNotIn(secret, shown)
        self.assertIn("https://api.example.test", shown)

    def test_copy_keeps_fixed_check_request_inside_server_and_rejects_stale_source(self):
        source = CustomRule(id=uuid.uuid4(), name="original", pattern="demo_[A-Za-z0-9]{24}", revision=2,
                            verification={"url": "https://api.example.test/check?key=secret-query",
                                          "method": "POST", "headers": [{"name": "X-Key", "value": "fixed-secret"}]})
        saved = []

        class Bound:
            @staticmethod
            def get_rule(rule_id):
                return source if rule_id == source.id else None

            @staticmethod
            def create_rule(rule):
                saved.append(rule)
                return rule

        @contextmanager
        def lock(*_args):
            yield Bound()

        request = {"name": "copied", "pattern": "demo_[A-Za-z0-9]{24}",
                   "copy_verification_from": str(source.id), "copy_verification_revision": 2}
        with patch.object(rule_service, "locked_record", side_effect=lock), patch.object(
            rule_service, "validate_rule"
        ), patch.object(rule_service, "_company_host"):
            shown = rule_service.create_rule(object(), request, "operator")
            self.assertEqual(saved[0].verification, source.verification)
            self.assertNotIn("fixed-secret", json.dumps(shown))
            self.assertNotIn("secret-query", json.dumps(shown))
            with self.assertRaises(ServiceError) as stale:
                rule_service.create_rule(object(), {**request, "copy_verification_revision": 1}, "operator")
        self.assertEqual(stale.exception.reason.value, "CONFLICT")
        self.assertEqual(len(saved), 1)


class CollectorBodyTests(unittest.TestCase):
    def test_invalid_token_is_rejected_before_body_read(self):
        consumed = []
        forwarded = []

        async def receive():
            consumed.append(True)
            return {"type": "http.request", "body": b"large body", "more_body": False}

        async def send(message):
            forwarded.append(message)

        async def app(scope, receive, send):
            await receive()

        scope = {"type": "http", "method": "POST", "path": f"/api/v1/coverage/collector/{uuid.uuid4()}/runs",
                 "headers": [(b"x-cremore-collector-token", b"bad")], "state": {}}
        with patch("cremore.controller.collector_pre_auth_middleware.coverage_service.authorize_collector",
                   side_effect=ValueError("COLLECTOR_UNAUTHORIZED")):
            asyncio.run(CollectorPreAuth(app, object())(scope, receive, send))
        self.assertEqual(consumed, [])
        self.assertEqual(forwarded[0]["status"], 401)


class SlackReceiverCacheTests(unittest.TestCase):
    def test_decryption_is_cached_but_setting_change_is_immediate(self):
        class Repo:
            def __init__(self):
                self.setting = {"updated_at": "first", "value": {"sealed": "ciphertext-1"}}

            def get_setting(self, key):
                self.assert_key(key)
                return self.setting

            @staticmethod
            def assert_key(key):
                if key != "slack:app":
                    raise AssertionError(key)

        repo, settings = Repo(), object()
        calls = []

        def decrypt(_settings, _repo):
            calls.append(repo.setting["value"]["sealed"])
            return calls[-1]

        with patch.object(slack_receiver, "_configuration_uncached", side_effect=decrypt):
            self.assertEqual(slack_receiver.configuration(settings, repo), "ciphertext-1")
            self.assertEqual(slack_receiver.configuration(settings, repo), "ciphertext-1")
            repo.setting = {"updated_at": "second", "value": {"sealed": "ciphertext-2"}}
            self.assertEqual(slack_receiver.configuration(settings, repo), "ciphertext-2")
        self.assertEqual(calls, ["ciphertext-1", "ciphertext-2"])


class ArtifactBudgetTests(unittest.TestCase):
    @staticmethod
    def _zip() -> bytes:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("a.txt", "safe text")
            archive.writestr("b.txt", "more safe text")
        return output.getvalue()

    def test_zip_entry_limit_is_checked_before_zipfile_allocates_list(self):
        limits = replace(DEFAULT_LIMITS, max_zip_entries=1)
        data = self._zip()
        with patch("cremore.engine.extraction.artifact_engine.zipfile.ZipFile",
                   side_effect=AssertionError("ZIP listing should not start")):
            batches = list(read_artifact(io.BytesIO(data), "test.zip", limits=limits))
        self.assertIn("ARTIFACT_ZIP_INDEX_LIMIT", batches[-1].reasons)

    def test_normal_zip_still_reads_and_oversize_root_is_rejected(self):
        data = self._zip()
        self.assertNotIn("ARTIFACT_ZIP_INDEX_LIMIT",
                         list(read_artifact(io.BytesIO(data), "test.zip"))[-1].reasons)
        limited = replace(DEFAULT_LIMITS, max_input_bytes=len(data) - 1)
        self.assertIn("ARTIFACT_SIZE_LIMIT",
                      list(read_artifact(io.BytesIO(data), "test.zip", limits=limited))[-1].reasons)

    def test_unknown_spool_size_and_upload_stop_before_exceeding_budget(self):
        with self.assertRaises(ArtifactSizeLimitError):
            spool(io.BytesIO(b"12345"), None, reserve=0, max_bytes=4)
        with self.assertRaises(ServiceError) as raised:
            Upload("5", max_bytes=4)
        self.assertEqual(raised.exception.detail, "ARTIFACT_UPLOAD_LIMIT")
        upload = Upload(None, max_bytes=4)
        try:
            upload.write(b"1234")
            with self.assertRaises(ServiceError):
                upload.write(b"5")
            self.assertEqual(upload.size, 4)
        finally:
            upload.close()

    def test_nested_zip_spools_share_one_disk_budget(self):
        inner = self._zip()

        def containing(name, data):
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(name, data)
            return output.getvalue()

        middle = containing("inner.zip", inner)
        outer = containing("middle.zip", middle)
        budget = len(middle) + len(inner) - 1
        limits = replace(DEFAULT_LIMITS, memory_member_bytes=1, max_spool_bytes=budget,
                         disk_reserve_bytes=0)
        batches = list(read_artifact(io.BytesIO(outer), "outer.zip", limits=limits))
        self.assertIn("ARTIFACT_SIZE_LIMIT", batches[-1].reasons)

    def test_range_advertised_total_is_rejected_before_body(self):
        def handler(request):
            return httpx.Response(206, headers={"Content-Range": "bytes 0-0/5", "Content-Length": "1"},
                                  content=b"x")

        with httpx.Client(transport=httpx.MockTransport(handler)) as client, self.assertRaises(ArtifactSizeLimitError):
            RangeStream(client, "https://example.test/file", max_input_bytes=4)

    def test_upload_rechecks_same_zip_when_artifact_limits_change(self):
        class Store:
            def __init__(self):
                self.rows = {}

            def cached(self, *key):
                return self.rows.get(key)

            def cache(self, *args, reasons, fmt):
                self.rows[args[:-1]] = {"detections": [], "reasons": reasons}

        data = self._zip()
        settings = SimpleNamespace(artifact_max_input_bytes=1 << 20, artifact_max_spool_bytes=1 << 20,
                                   artifact_max_zip_entries=1, artifact_max_zip_directory_bytes=1 << 20,
                                   artifact_scan_processes=1)
        engine = SimpleNamespace(scan_digest="fixed-policy", config=SimpleNamespace(verify=VerifierConfig()))
        orchestrator = SimpleNamespace(engine=engine, config=engine.config, refresh_rules=lambda: None,
                                       kept_detections=lambda *_: [])
        ctx = SimpleNamespace(repo=object(), settings=settings, orchestrator=orchestrator)
        upload = SimpleNamespace(file=io.BytesIO(data), size=len(data), expected=None, sha256=hashlib.sha256(data))
        store, calls = Store(), []

        def scan(_engine, _stream, _resource, *, limits, **_kwargs):
            calls.append(limits.max_zip_entries)
            reasons = {"ARTIFACT_ZIP_INDEX_LIMIT"} if limits.max_zip_entries < 2 else set()
            return ArtifactScan(done=True, complete=not reasons, reasons=reasons)

        with patch.object(artifact_upload_service, "ScanStore", return_value=store), patch.object(
            artifact_upload_service, "scan_artifact", side_effect=scan
        ), patch.object(artifact_upload_service, "rust_engine", return_value=engine), patch(
            "cremore.engine.github.scan_switch_store.verify_config_for", return_value=VerifierConfig()
        ), patch("cremore.engine.scanning.verification_switch_store.switch", return_value={"enabled": False}):
            first = artifact_upload_service._detect(ctx, upload, "two-files.zip")
            settings.artifact_max_zip_entries = 3
            second = artifact_upload_service._detect(ctx, upload, "two-files.zip")
            third = artifact_upload_service._detect(ctx, upload, "two-files.zip")
        self.assertEqual(calls, [1, 3])
        self.assertEqual((first[2], second[2], third[2]), (False, True, True))
        self.assertEqual((first[5], second[5], third[5]), (False, False, True))


class NotionCoverageTests(unittest.TestCase):
    def test_parent_run_preserves_safe_attachment_reasons_and_hosts(self):
        saved = []
        bound = SimpleNamespace(complete_job=lambda *args, **kwargs: saved.append(kwargs["coverage"]))
        job = SimpleNamespace(id=uuid.uuid4(), kind="content")
        tasks = [{"kind": "ROOT", "result": {"failed": 1,
                  "failure_reasons": {"NOTION_ATTACHMENT_ADDRESS_BLOCKED": 1},
                  "blocked_attachment_hosts": ["files.example.test", "https://bad.test/?token=secret"]}},
                 {"kind": "ROOT", "result": {"failed": 1,
                  "failure_reasons": {"NOTION_ATTACHMENT_DNS_FAILED": 1},
                  "blocked_attachment_hosts": ["other.example.test"]}}]
        _finish_succeeded(bound, job, tasks)
        self.assertEqual(saved[0]["failed"], 2)
        self.assertEqual(saved[0]["failure_reasons"], {
            "NOTION_ATTACHMENT_ADDRESS_BLOCKED": 1, "NOTION_ATTACHMENT_DNS_FAILED": 1})
        self.assertEqual(saved[0]["blocked_attachment_hosts"], ["files.example.test", "other.example.test"])


if __name__ == "__main__":
    unittest.main()
