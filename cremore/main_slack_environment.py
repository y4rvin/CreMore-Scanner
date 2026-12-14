"""운영 앱을 수정하지 않는 Slack 개발 환경 도구: manifest 생성·검사·별도 환경으로 실행."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from cremore.config import (
    SLACK_DLP_EVENTS_PATH,
    SLACK_OAUTH_BOT_SCOPES,
    SLACK_OAUTH_RETURN_PATH,
    Settings,
)
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.engine.secretstore.sealing_key_engine import validate_sealing
from cremore.engine.slack import app_environment_engine as apps

_ENTRYPOINTS = {"api": "cremore.main", "events": "cremore.main_slack_monitor", "worker": "cremore.main_worker"}
_SECRETS = ("FINGERPRINT_KEY", "POSTGRES_PASSWORD", "SEALING_KEY", "SEALING_KEY_PREVIOUS",
            "SEALING_KMS_KEY_ID", "SEALING_KEY_CIPHERTEXT", "SEALING_KEY_CIPHERTEXT_PREVIOUS",
            "SEALING_PASSPHRASE", "SEALING_PASSPHRASE_PREVIOUS", "CONTROL_SEALING_KEY",
            "SEALING_PUBLIC_KEYS_FILE", "SEALING_PRIVATE_KEYS_FILE", "AUDIT_CHAIN_KEY")


def manifest(mode, origin, production_origin):
    """비밀이 없는 새 앱 템플릿만 만든다. apps.manifest.update/create를 호출하지 않는다."""
    origin, production_origin = origin.rstrip("/"), production_origin.rstrip("/")
    events, redirect = origin + SLACK_DLP_EVENTS_PATH, origin + SLACK_OAUTH_RETURN_PATH
    apps.endpoints(mode, events, production_origin + SLACK_DLP_EVENTS_PATH, redirect)
    name = "CreMore-Guard Dev" if mode == "development" else "CreMore-Guard"
    return {"display_information": {"name": name, "description": "Detect exposed credentials and send security alerts."},
            "features": {"bot_user": {"display_name": name, "always_online": False}},
            "oauth_config": {"redirect_urls": [redirect], "scopes": {"bot": list(SLACK_OAUTH_BOT_SCOPES)}},
            "settings": {"event_subscriptions": {"request_url": events,
                                                  "bot_events": ["message.channels", "message.groups"]},
                         "socket_mode_enabled": False, "token_rotation_enabled": False}}


def development_environment(path):
    """명시한 개발 파일만 사용. 셸의 운영 Slack/DB/봉인 키와 기본 .env를 상속하지 않는다."""
    path = Path(path).resolve(strict=True)
    # ${SLACK_CLIENT_SECRET} 같은 셸/다른 환경의 비밀 참조도 해석하지 않는다.
    values = {key: value for key, value in dotenv_values(path, interpolate=False).items() if value is not None}
    required = ("SLACK_APP_ENVIRONMENT", "SLACK_APP_ID", "SLACK_SIGNING_SECRET", "SLACK_EVENTS_URL",
                "SLACK_PRODUCTION_APP_ID", "SLACK_PRODUCTION_EVENTS_URL", "SLACK_CLIENT_ID", "SLACK_CLIENT_SECRET",
                "SLACK_OAUTH_REDIRECT_URI", "DATABASE_URL", "FINGERPRINT_KEY", "SEALING_KEY")
    if values.get("SLACK_APP_ENVIRONMENT") != "development" or any(not values.get(key) for key in required):
        raise ValueError("SLACK_DEVELOPMENT_FILE_INCOMPLETE")
    if any(values.get(key) for key in _SECRETS if key not in ("FINGERPRINT_KEY", "POSTGRES_PASSWORD", "SEALING_KEY")):
        raise ValueError("SLACK_DEVELOPMENT_REMOTE_KEYS_FORBIDDEN")
    aliases = {field.alias for field in Settings.model_fields.values() if field.alias}
    if set(values) - aliases - {"PUBLIC_HOST"}:
        raise ValueError("SLACK_DEVELOPMENT_FILE_UNKNOWN_SETTING")
    runtime = {key: value for key, value in os.environ.items()
               if not key.upper().startswith(("SLACK_", "SEALING_", "PG", "CREMORE_"))
               and key.upper() not in (*_SECRETS, "DATABASE_URL", "PUBLIC_HOST")}
    # 빈 값도 덮어써 /run/secrets나 셸의 운영 키로 조용히 폴백하지 않게 한다.
    runtime.update(dict.fromkeys(_SECRETS, ""))
    runtime.update({field.alias: "" for name, field in Settings.model_fields.items() if name.startswith("slack_")})
    runtime.update(values)
    runtime.update(CREMORE_ENV_FILE=str(path), AWS_EC2_METADATA_DISABLED="true", ISOLATED_DEPLOYMENT="false")
    settings = Settings(_env_file=None, **{key: runtime[key] for key in aliases if key in runtime})
    apps.validate(settings)
    settings.validate_safety("api")
    validate_sealing(settings)
    db = make_url(settings.sqlalchemy_url)
    if (db.get_backend_name() != "postgresql" or db.host not in ("127.0.0.1", "localhost", "::1")
            or not (db.database or "").startswith("cremore_slack_dev") or db.query):
        raise ValueError("SLACK_DEVELOPMENT_DATABASE_REQUIRED")
    if settings.sealing_key.strip().lower() == settings.fingerprint_key.strip().lower():
        raise ValueError("SLACK_DEVELOPMENT_DISTINCT_KEYS_REQUIRED")
    host = urlsplit(settings.slack_events_url).hostname
    if values.get("PUBLIC_HOST") and values["PUBLIC_HOST"] != host:
        raise ValueError("SLACK_DEVELOPMENT_PUBLIC_HOST_MISMATCH")
    runtime["PUBLIC_HOST"] = host
    return runtime


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    template = commands.add_parser("manifest", help="Print a new-app manifest; never change an existing Slack app")
    template.add_argument("--environment", choices=("development", "production"), required=True)
    template.add_argument("--origin", required=True)
    template.add_argument("--production-origin", required=True)
    for name in ("check", "run"):
        command = commands.add_parser(name)
        command.add_argument("--env-file", required=True)
        if name == "run":
            command.add_argument("--component", choices=tuple(_ENTRYPOINTS), required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "manifest":
            print(json.dumps(manifest(args.environment, args.origin, args.production_origin), indent=2))
            return 0
        runtime = development_environment(args.env_file)
        if args.command == "check":
            print(json.dumps({"environment": "development", "app_id": runtime["SLACK_APP_ID"],
                              "isolated_database": True, "configuration_valid": True}))
            return 0
        if args.component != "api":
            # 환경 파일에 있어도 worker/수신기 프로세스 환경에 OAuth 비밀을 남기지 않는다.
            for key in ("SLACK_CLIENT_ID", "SLACK_CLIENT_SECRET", "SLACK_OAUTH_REDIRECT_URI"):
                runtime[key] = ""
        if args.component == "worker":
            runtime["SLACK_SIGNING_SECRET"] = ""
        return subprocess.run([sys.executable, "-m", _ENTRYPOINTS[args.component]], env=runtime, check=False).returncode
    except (ContactError, ValueError, OSError, ArgumentError):
        # 파일·DSN·비밀 원문·SaaS·클라우드 오류는 stdout/stderr에 내보내지 않는다.
        print("SLACK_ENVIRONMENT_CONFIGURATION_REJECTED (see deploy/slack/development.env.example)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
