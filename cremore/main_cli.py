"""
cremore: 사용자 CLI

1. 명령은 아래 COMMANDS 표 한 줄씩이다: (명령, 메서드, 경로, 위치 인자, 본문 옵션). 같은 일은 API로도 할 수 있다
2. 로그인·토큰이 없다: CREMORE_API_URL(기본 http://127.0.0.1:<API_PORT, 없으면 18080>)을 부르고 모든 요청에 X-CreMore-Client: cli를 붙인다.
   변경 요청에는 Idempotency-Key와, 본문이 없어도 Content-Type: application/json을 붙인다(API가 다른 형식을 거절한다)
3. 출력은 표(기본) 또는 --output json(API 응답 그대로). 종료 코드: 0 성공, 1 오류, 2 입력, 3 인증·권한, 4 충돌(410 포함),
   5 조건 불충족, 6 속도 제한, 7 서버 준비 안 됨(503)
4. cremore admin …은 제어부 호스트의 관리 명령(main_admin)을 그대로 부른다

본문 옵션 표기: "name"(--name 값 → name), "name:field"(필드 이름 바꿈), "name!"(필수), "name[]"(여러 번),
"name@"(JSON 파일을 읽어 그 필드에), "name@file"(텍스트 파일 내용을 문자열로), "@"(--file JSON 파일이 본문 전체)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import httpx

DEFAULT_API_URL = "http://127.0.0.1:18080"
COMMANDS = [
    ("health", "GET", "operations/status", [], []),
    ("audit verify", "GET", "audit/integrity", [], []),
    ("connection list", "GET", "connections", [], []),
]
EXIT = {400: 2, 401: 3, 403: 3, 404: 1, 409: 4, 410: 4, 422: 5, 429: 6, 503: 7}


class CliError(Exception):
    def __init__(self, message: str, code: int = 1, body: dict | None = None) -> None:
        super().__init__(message)
        self.code, self.body = code, body


def _option(spec: str) -> dict:
    """본문 옵션 표기 → {flag, field, required, many, file, text, query, number, bool}"""
    text = "@file" in spec
    name = spec.replace("@file", "").rstrip("!?#^").removesuffix("[]").removesuffix("@").rstrip("!?#^")
    flag, _, field = name.partition(":")
    return {"flag": flag, "field": (field or flag).replace("-", "_"), "required": "!" in spec, "many": "[]" in spec,
            "file": "@" in spec and not text, "text": text, "query": "?" in spec, "number": "#" in spec,
            "bool": "^" in spec}


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="cremore", description="CreMore CLI")
    port = os.environ.get("API_PORT", "")
    root.add_argument("--api-url", default=os.environ.get("CREMORE_API_URL", "")
                      or (f"http://127.0.0.1:{port}" if port.isdecimal() else DEFAULT_API_URL))
    root.add_argument("--output", choices=("table", "json"), default="table")
    sub = root.add_subparsers(dest="command", required=True)
    admin =sub.add_parser("admin", help="제어부 호스트 관리 명령(main_admin)")
    admin.add_argument("rest", nargs=argparse.REMAINDER)
    for name, _method, _path, positional, options in COMMANDS:
        p = sub.add_parser(name.replace(" ", "-"))
        for pos in positional:
            p.add_argument(pos)
        for spec in options:
            o = _option(spec)
            if o["flag"] == "":
                p.add_argument("--file", required=True, help="본문 JSON 파일")
            elif o["bool"]:
                p.add_argument(f"--{o['flag']}", choices=("true", "false"), required=o["required"])
            else:
                p.add_argument(f"--{o['flag']}", required=o["required"], action="append" if o["many"] else "store",
                               type=int if o["number"] else str)
    return root


def _normalize(argv: list[str]) -> list[str]:
    """'audit verify' 꼴로: 'audit verify' → 'audit-verify'(표의 두·세 단어 명령)"""
    names = {name for name, *_ in COMMANDS if " " in name}
    for i in range(len(argv)):
        for size in (3, 2):  # 긴 이름부터
            if " ".join(argv[i:i + size]) in names and not argv[i].startswith("-"):
                return argv[:i] + ["-".join(argv[i:i + size])] + argv[i + size:]
    return argv


class Client:
    """제어부 API 클라이언트(토큰 없음, 요청 통로 머리글 X-CreMore-Client: cli)"""

    def __init__(self, api_url: str, http: httpx.Client | None = None) -> None:
        if not api_url:
            raise CliError("--api-url or CREMORE_API_URL is required", 2)
        self.api_url, self.http = api_url.rstrip("/"), http or httpx.Client(timeout=30, follow_redirects=False)

    def call(self, method: str, path: str, body: dict | None = None, query: dict | None = None,
             headers: dict | None = None) -> dict | str:
        headers = {**(headers or {}), "X-CreMore-Client": "cli"}
        if method != "GET":
            headers["Idempotency-Key"] = str(uuid.uuid4())
            headers["Content-Type"] = "application/json"
        response = self.http.request(method, f"{self.api_url}/api/v1/{path}", json=body, params=query or None,
                                     headers=headers)
        try:
            data = response.json() if response.content else {}
        except ValueError:
            raise CliError("INVALID_API_RESPONSE") from None
        if response.status_code >= 400:
            if not isinstance(data, dict):
                raise CliError("INVALID_API_RESPONSE", EXIT.get(response.status_code, 1))
            raise CliError(str(data.get("detail") or data.get("error") or response.status_code),
                           EXIT.get(response.status_code, 1), data)
        return data


def _body(args, options: list[str]) -> tuple[dict | None, dict]:
    body, query = {}, {}
    for spec in options:
        o = _option(spec)
        if o["flag"] == "":
            body = _load(args.file)
            continue
        value = getattr(args, o["flag"].replace("-", "_"))
        if value is None:
            continue
        if o["file"]:
            value = _load(value)
        if o["text"]:
            value = Path(value).read_text(encoding="utf-8")
        if o["bool"]:
            value = value == "true"
        (query if o["query"] else body)[o["field"]] = value
    return body or None, query


def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _print(data, output: str) -> None:
    if isinstance(data, str):
        print(data, end="" if data.endswith("\n") else "\n")
        return
    if output == "json":
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
        return
    rows = data.get("items") if isinstance(data, dict) and isinstance(data.get("items"), list) else None
    if rows is None:
        for key, value in (data or {}).items():
            print(f"{key:24} {json.dumps(value, ensure_ascii=False, default=str) if isinstance(value, dict | list) else value}")
        return
    if not rows:
        print("(없음)")
        return
    columns = [k for k in rows[0] if not isinstance(rows[0][k], dict | list)][:7]
    widths = {c: min(max(len(c), *(len(str(r.get(c, ""))) for r in rows)), 40) for c in columns}
    print("  ".join(c.ljust(widths[c]) for c in columns))
    for r in rows:
        print("  ".join(str(r.get(c, ""))[:40].ljust(widths[c]) for c in columns))


def main(argv: list[str] | None = None, client: Client | None = None) -> int:
    args = parser().parse_args(_normalize(list(sys.argv[1:] if argv is None else argv)))
    try:
        if args.command == "admin":
            from cremore import main_admin

            return main_admin.run(args.rest) or 0
        client = client or Client(args.api_url)
        _, method, path, positional, options = next(c for c in COMMANDS if c[0].replace(" ", "-") == args.command)
        body, query = _body(args, options)
        data = client.call(method, path.format(**{p: getattr(args, p) for p in positional}), body, query)
        _print(data, args.output)
        return 0
    except CliError as exc:
        if args.output == "json" and exc.body is not None:
            print(json.dumps(exc.body, ensure_ascii=False))
        print(f"오류: {exc}", file=sys.stderr)
        return exc.code
    except httpx.HTTPError as exc:
        print(f"오류: {type(exc).__name__}", file=sys.stderr)
        return 1


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
