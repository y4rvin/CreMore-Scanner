"""
CodeQL이 보안 결과를 내면 job을 실패시키는 검사 (Security 워크플로)

CodeQL이 쓴 SARIF 파일을 모두 읽어, 규칙에 ``security-severity`` 점수(CodeQL의 CVSS식 등급)가 있거나
수준이 ``error``인 결과가 하나라도 있으면 실패한다. 결과마다 위치를 함께 출력해 code scanning 화면 없이
job 로그만으로 조치할 수 있게 한다. ``ACCEPTED``·``ACCEPTED_SINKS``에 적은 검토된 결과는 이유와 함께
출력하고 실패로 세지 않는다.
"""

from __future__ import annotations

import json
import pathlib
import sys

# 검토를 마친 결과: 파일 하나의 규칙 하나와 그대로 두는 이유. 같은 규칙이 다른 파일에서 나오면
# 여전히 실패한다.
ACCEPTED = {
    ("py/weak-sensitive-data-hashing", "cremore/engine/detection/fingerprint_engine.py"): (
        "finding fingerprints are HMAC-SHA256 under the installation's required FINGERPRINT_KEY "
        "(32+ random bytes) for de-duplication and inventory matching, not password storage; a slow "
        "KDF would orphan every stored fingerprint and make bulk matching impractical"
    ),
    # Security 실행 42342003529에서 코드로 확인한 오탐
    ("py/weak-sensitive-data-hashing", "cremore/engine/control/plan_engine.py"): (
        "SHA-256 here names random 32-byte keys (key_version) and stores high-entropy issued tokens for lookup "
        "(token_hash); neither is a password, and changing the hash would orphan every stored key version and token row"
    ),
    ("py/clear-text-logging-sensitive-data", "cremore/main_slack_environment.py"): (
        "the printed Slack manifest holds only the app name, scopes and public request/redirect URLs built from the "
        "--origin arguments; development_environment() secrets are never part of the manifest or the check output"
    ),
}

# Security 실행 37110946850(1b96955)에서 쿼리가 실제 동작과 맞지 않는다고 검토한 결과. 새로 받아들이는
# 결과는 규칙·경로·CodeQL 주 위치의 줄 지문까지 묶는다. 같은 파일의 다른 sink나 바뀐 sink는 여전히
# 실패한다.
ACCEPTED_SINKS = {
    ("js/missing-origin-check", "web/console/views/rules/preview.worker.ts", "cf6424765f9abf35:1"): (
        "this is a DedicatedWorkerGlobalScope created by use-preview.ts, not a Window message listener; "
        "foreign windows cannot address its private Worker channel, and the owner enforces size/time bounds"
    ),
    ("py/weak-sensitive-data-hashing", "cremore/utils/bcrypt_pbkdf.py", "93c80aee8fbccdd2:1"): (
        "SHA-512 is the specified preprocessing step of OpenBSD bcrypt_pbkdf, followed by costly "
        "bcrypt rounds and XOR; only the derived key decrypts existing OpenSSH input, with no password-hash storage"
    ),
    ("py/weak-sensitive-data-hashing", "cremore/engine/detection/openpgp_engine.py", "29a80993f6733c7f:1"): (
        "OpenPGP v4 requires SHA-1 over public packet material for its interoperable fingerprint; "
        "secret fields are excluded and key consistency is checked separately; v6 uses SHA-256"
    ),
}


def accepted_reason(finding):
    """
    검토를 마쳐 받아들인 결과면 그 이유를 찾는다

    Args:
        finding: findings()가 낸 (점수, 규칙 ID, '경로:줄', 메시지, 주 위치 줄 지문) 튜플

    Returns:
        str | None: ACCEPTED(규칙·파일) 또는 ACCEPTED_SINKS(규칙·파일·지문)에 적은 이유, 해당하지 않으면 None
    """
    _, rule, where, _, fingerprint = finding
    path = where.rsplit(":", 1)[0]
    return ACCEPTED.get((rule, path)) or ACCEPTED_SINKS.get((rule, path, fingerprint))


def rules_by_id(run: dict) -> dict:
    """
    SARIF run 하나에 정의된 규칙을 ID로 찾을 수 있게 모은다

    Args:
        run: SARIF의 runs 항목 하나

    Returns:
        dict: 규칙 ID -> 규칙 정의 (도구 본체와 확장의 규칙을 모두 담는다)
    """
    rules = {}
    for component in [run.get("tool", {}).get("driver", {}), *run.get("tool", {}).get("extensions", [])]:
        for rule in component.get("rules", []) or []:
            rules[rule.get("id")] = rule
    return rules


def findings(sarif: dict):
    """
    SARIF 문서에서 job을 실패시킬 수 있는 결과를 하나씩 낸다

    규칙에 security-severity 점수가 없고 수준도 error가 아니면 건너뛴다. 결과에 수준이 없으면 규칙의
    defaultConfiguration을, 그것도 없으면 warning으로 본다.

    Args:
        sarif: 읽어 들인 SARIF JSON

    Returns:
        Iterator[tuple]: (점수 또는 None, 규칙 ID, '경로:줄', 메시지, primaryLocationLineHash 지문 또는 None)
    """
    for run in sarif.get("runs", []):
        rules = rules_by_id(run)
        for result in run.get("results", []) or []:
            rule = rules.get(result.get("ruleId"), {})
            props = rule.get("properties", {}) or {}
            score = props.get("security-severity")
            level = result.get("level") or (rule.get("defaultConfiguration", {}) or {}).get("level", "warning")
            if score is None and level != "error":
                continue
            location = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            path = location.get("artifactLocation", {}).get("uri", "?")
            line = location.get("region", {}).get("startLine", "?")
            fingerprint = (result.get("partialFingerprints") or {}).get("primaryLocationLineHash")
            yield score, result.get("ruleId"), f"{path}:{line}", result.get("message", {}).get("text", ""), fingerprint


def main(directory: str) -> int:
    """
    SARIF 디렉터리를 검사해 결과를 출력하고 종료 코드를 돌려준다

    Args:
        directory: CodeQL analyze가 SARIF를 쓴 디렉터리 (예: 'codeql-results')

    Returns:
        int: 받아들이지 않은 결과가 있거나 SARIF 파일이 하나도 없으면 1, 아니면 0
    """
    files = sorted(pathlib.Path(directory).glob("*.sarif"))
    if not files:
        print(f"no SARIF output in {directory}", file=sys.stderr)
        return 1
    found = [f for file in files for f in findings(json.loads(file.read_text(encoding="utf-8")))]
    accepted = [f for f in found if accepted_reason(f)]
    failing = [f for f in found if f not in accepted]
    for score, rule, where, message, _fingerprint in sorted(failing, key=lambda f: -float(f[0] or 10)):
        print(f"[{score or 'error'}] {rule} {where}: {message}")
    for finding in accepted:
        print(f"[accepted] {finding[1]} {finding[2]}: {accepted_reason(finding)}")
    print(f"{len(failing)} security finding(s) in {len(files)} SARIF file(s); {len(accepted)} accepted")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "codeql-results"))
