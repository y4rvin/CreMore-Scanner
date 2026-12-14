"""전체 PR 차이에서 기존 규칙대로 빌드 대상과 의존성 감사(security.yml) 대상을 고른다."""

import json
import os
import subprocess

# name: (Dockerfile, build target). An empty target builds the last stage.
components = {
    "api": ("Dockerfile", ""),
    "web": ("web/Dockerfile", ""),
}
selected = set()
install_smoke = False
version_checks = False
VERSION_INPUTS = {"pyproject.toml", "web/package.json", "deploy/helm/cremore/Chart.yaml"}
# The install smoke starts the web container, so keep it for image and startup configuration changes.
WEB_INSTALL_INPUTS = {
    "web/Dockerfile", "web/Dockerfile.dockerignore", "web/package.json",
    "web/package-lock.json", "web/.npmrc",
}
# security.yml audits an ecosystem on a PR only when its dependency inputs change.
AUDIT_INPUTS = {
    "python": {"pyproject.toml", "requirements.txt", "requirements-build.txt"},
    "web": {"web/package.json", "web/package-lock.json", "web/.npmrc"},
}
audits = set()
if os.environ["EVENT_NAME"] != "pull_request":
    selected.update(components)
    audits.update(AUDIT_INPUTS)
else:
    # --no-renames includes both old and new paths when files move.
    # NUL delimiters preserve spaces and newlines in filenames.
    diff = subprocess.check_output([
        "git", "diff", "--name-only", "--no-renames", "-z",
        os.environ["BASE_SHA"] + "..." + os.environ["HEAD_SHA"], "--",
    ])
    for raw in diff.split(b"\0"):
        if not raw:
            continue
        path = os.fsdecode(raw)
        audits.update(name for name, inputs in AUDIT_INPUTS.items() if path in inputs)
        if path in VERSION_INPUTS:
            version_checks = True
        if path.startswith("web/"):
            selected.add("web")
            if path in WEB_INSTALL_INPUTS or path.startswith("web/next.config."):
                install_smoke = True
        elif path.startswith("cremore/") or path in {
            "Dockerfile", "README.md", "pyproject.toml",
            "requirements.txt", "requirements-build.txt",
        }:
            selected.add("api")
        elif path.startswith("rust/"):
            # The Python image carries the cremore_scan wheel built from the Rust workspace.
            selected.add("api")
        elif path.startswith("docs/") or path in {
            "ARCHITECTURE.md", "THIRD_PARTY_NOTICES.md", "LICENSE",
        }:
            continue
        else:
            # Shared deployment/build inputs and unknown paths rebuild all.
            # This includes .dockerignore, Dockerfile.dockerignore, .github/,
            # compose files, and deploy/cloudformation copied into the API.
            selected.update(components)
            audits.update(AUDIT_INPUTS)
matrix = {"include": [
    {"component": name, "context": ".", "file": file, "target": target}
    for name, (file, target) in components.items() if name in selected
]}
with open(os.environ["GITHUB_OUTPUT"], "a") as output:
    print("api=" + str("api" in selected).lower(), file=output)
    print("web=" + str("web" in selected).lower(), file=output)
    print("containers=" + str(bool(selected)).lower(), file=output)
    print("install_smoke=" + str(install_smoke or bool(selected - {"web"})).lower(), file=output)
    print("version_checks=" + str(version_checks or "api" in selected).lower(), file=output)
    for name in AUDIT_INPUTS:
        print(f"audit_{name}=" + str(name in audits).lower(), file=output)
    print("matrix=" + json.dumps(matrix, separators=(",", ":")), file=output)
