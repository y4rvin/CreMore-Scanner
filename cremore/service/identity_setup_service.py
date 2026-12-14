"""
사내 설치의 서버 기본 신원(AWS IAM Roles Anywhere) 준비 — ``cremore-setup /project --identity request|install|check``

setup 컨테이너(root, 망 없음)가 프로젝트 폴더의 ``secrets/identity/``만 본다. 개인키는 이 서버에서 만들고 밖으로 내보내지 않는다.

1. request: 역할(수집 쪽 collector)마다 EC P-256 키(PKCS#8)와 CSR(CN·SAN URI·clientAuth)을 만든다. 보안 계정 스택 명령을
   값이 채워진 채 보인다. --test-ca(데모)면 이 서버가 만든 시험 CA가 CSR에 서명한다 — 운영은 회사 PKI가 서명한다
2. install: 회사 PKI가 돌려준 인증서(<역할>.crt)·스택 출력(stack-outputs.json)·AWS 서명 도우미를 확인하고, 서비스가 마운트할 폴더
   (collector/)의 파일·주인·권한과 ``.env``(폴더·ARN·COMPOSE_FILE)를 맞춘다. 계정 역할 명령과 Helm 값을 보인다
3. check: 1·2의 결과를 단계마다 판정하고 고칠 방법을 붙인다(파일을 바꾸지 않는다). 설치 스크립트 --check가 부른다

서비스가 도는 사용자는 Compose 정의(``user: ${CREMORE_UID:-65532}:${CREMORE_GID:-65532}``)와 같게 ``.env``의 CREMORE_UID·CREMORE_GID,
없으면 이미지 기본 사용자(IMAGE_USER_ID)다. 개인키는 그 사용자만 읽고(0400), 나머지 파일은 root 0444, 도우미는 root 0555다.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import platform
import re
import shlex
from itertools import pairwise
from pathlib import Path

from cremore.config import ENV_FILE, IMAGE_USER_ID, SETUP_SECRETS_DIR
from cremore.engine.identity import server_certificate_engine as certs
from cremore.engine.operations.env_file_engine import initial_text, put, values
from cremore.utils.private_file import give_to, write_private

ROLES = ("collector",)
FOLDER = "identity"
STACK_NAME = "cremore-roles-anywhere"
SECURITY_TEMPLATE = "deploy/cloudformation/roles-anywhere-security-account.yaml"
AWS_CONFIG_TEMPLATE = "deploy/compose/identity/roles-anywhere.aws-config"
OVERLAYS = {"collector": "deploy/compose/identity/aws-roles-anywhere.yml"}
# 컨테이너 안 경로(overlay의 마운트 자리)
MOUNT = {"collector": "/run/cremore-roles-anywhere"}
HELPER_IN_CONTAINER = "/opt/aws_signing_helper"
# AWS가 공개한 서명 도우미 판과 SHA-256(https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html).
# 서비스 컨테이너는 Linux다. 새 판으로 올릴 때 이 표와 문서를 함께 바꾼다
HELPER_VERSION = "1.8.6"
HELPER = {"x86_64": ("X86_64", "3553fdc515e5682541a9ebdd37031ec7f461169aa13ccbb6fbd5b7259644113d"),
          "aarch64": ("Aarch64", "b8a1800a9f483674a376170e1eabc0796a4ad3b7ac048670de9346975e9925dc")}
OUTPUTS = ("TrustAnchorArn", "CollectorProfileArn", "CollectorBaseRoleArn")
TEST_DAYS = 90
_DOMAIN = re.compile(r"(?=.{1,200}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d\Z")
_ORG = re.compile(r"o-[a-z0-9]{10,32}\Z")


class IdentityError(ValueError):
    """사람이 해야 할 일이 남아 멈춘 이유(문구 그대로 화면에 보인다)"""


def _folder(project: Path) -> Path:
    return project / SETUP_SECRETS_DIR / FOLDER


def run_user(project: Path) -> tuple[int, int]:
    """서비스 컨테이너의 사용자: Compose의 ``${CREMORE_UID:-<IMAGE_USER_ID>}`` 그대로(.env 값, 없으면 이미지 기본 사용자)"""
    current = values(initial_text(project))
    ids = []
    for name in ("CREMORE_UID", "CREMORE_GID"):
        value = current.get(name) or str(IMAGE_USER_ID)
        if not re.fullmatch(r"[1-9][0-9]{0,9}", value):
            raise IdentityError(f"{name} in .env must be a non-root numeric ID")
        ids.append(int(value))
    return ids[0], ids[1]


def roles(project: Path) -> list[str]:
    """이 서버가 띄우는 역할: COMPOSE_FILE이 없거나(한 대 설치) 한 대 파일·관리 서버 파일이 있으면 collector"""
    files = values(initial_text(project)).get("COMPOSE_FILE", "")
    if not files or "docker-compose.yml" in files or "compose.management.yml" in files:
        return list(ROLES)
    return []


def _state(project: Path) -> dict:
    path = _folder(project) / "identity.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise IdentityError("run cremore-setup /project --identity request first (secrets/identity/identity.json is missing)") from None


def common_name(role: str, state: dict) -> str:
    return f"cremore-{role}.{state['install_name']}"


def _write(path: Path, data: bytes, mode: int, uid: int = 0, gid: int = 0) -> None:
    """같은 폴더의 임시 파일에 쓰고 권한·주인을 맞춘 뒤 바꿔 끼운다(서비스는 다음 사용 때 새 파일을 읽는다)"""
    temporary = path.with_name(f".{path.name}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    give_to(temporary, uid, gid)
    temporary.chmod(mode)
    if os.name == "nt" and path.exists():  # Windows는 읽기 전용 파일을 바꿔 끼우지 못한다(시험 PC)
        path.chmod(0o600)
    os.replace(temporary, path)


def _key():
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.generate_private_key(ec.SECP256R1())


def _pem_key(key) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _extensions(builder, role: str, state: dict):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID

    usage = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
    return (builder.add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(
                f"spiffe://{state['domain']}/cremore/{role}")]), critical=False)
            .add_extension(usage, critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True))


def _name(cn: str):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _test_ca(folder: Path):
    """시험 CA(데모): 없으면 만들고, 있으면 읽는다. CA 개인키는 이 서버에 남는다 — 운영에서는 쓰지 않는다"""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    ca = folder / "test-ca"
    ca.mkdir(mode=0o700, exist_ok=True)
    if (ca / "ca.key").exists() and (ca / "ca.pem").exists():
        key = serialization.load_pem_private_key((ca / "ca.key").read_bytes(), password=None)
        return key, x509.load_pem_x509_certificate((ca / "ca.pem").read_bytes())
    key, now = _key(), dt.datetime.now(dt.UTC)
    usage = x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False)
    name = _name("CreMore test CA")
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).add_extension(usage, critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    _write(ca / "ca.key", _pem_key(key), 0o400)
    _write(ca / "ca.pem", cert.public_bytes(serialization.Encoding.PEM), 0o444)
    return key, cert


def _sign(csr, role: str, state: dict, ca_key, ca_cert) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    now = dt.datetime.now(dt.UTC)
    builder = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(csr.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
               .not_valid_after(now + dt.timedelta(days=TEST_DAYS))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    return _extensions(builder, role, state).sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def request(project: Path, *, domain: str, install_name: str = "", region: str, organization_id: str,
            test_ca: bool = False) -> list[str]:
    """
    역할마다 키·CSR을 만들고(있는 키는 그대로) 다음에 할 일을 돌려준다

    Args:
        project: 저장소 루트
        domain: 회사 도메인(SAN URI spiffe://<domain>/cremore/<역할>)
        install_name: 설치 이름(CN cremore-<역할>.<install_name>, 비면 domain)
        region: Roles Anywhere를 둘 AWS 리전
        organization_id: AWS Organizations ID(o-…)
        test_ca: 데모 — 이 서버의 시험 CA가 서명한다

    Returns:
        list[str]: 화면에 보일 줄(한 일과 다음 명령)
    """
    domain, install_name = domain.strip().lower(), (install_name or domain).strip().lower()
    if not _DOMAIN.fullmatch(domain) or not _DOMAIN.fullmatch(install_name):
        raise IdentityError("--domain and --install-name must be DNS names such as corp.example")
    if not _REGION.fullmatch(region or "") or not _ORG.fullmatch(organization_id or ""):
        raise IdentityError("--region (for example ap-northeast-2) and --organization-id (o-…) are required")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    folder, (uid, gid) = _folder(project), run_user(project)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    state = {"domain": domain, "install_name": install_name, "region": region, "organization_id": organization_id}
    write_private(folder / "identity.json", json.dumps(state, indent=2) + "\n", 0, 0)
    lines = []
    for role in roles(project):
        mounted = folder / role
        mounted.mkdir(mode=0o700, exist_ok=True)
        key_path = mounted / "private.pem"
        if key_path.exists():
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        else:
            key = _key()
            _write(key_path, _pem_key(key), 0o400, uid, gid)
            lines.append(f"made secrets/{FOLDER}/{role}/private.pem (stays on this server, owner {uid})")
        csr = _extensions(x509.CertificateSigningRequestBuilder().subject_name(_name(common_name(role, state))), role, state)
        csr = csr.sign(key, hashes.SHA256())
        _write(folder / f"{role}.csr", csr.public_bytes(serialization.Encoding.PEM), 0o644)
        lines.append(f"made secrets/{FOLDER}/{role}.csr (CN {common_name(role, state)})")
        if test_ca:
            ca_key, ca_cert = _test_ca(folder)
            _write(folder / f"{role}.crt", _sign(csr, role, state, ca_key, ca_cert), 0o644)
            _write(folder / "ca-bundle.pem", ca_cert.public_bytes(serialization.Encoding.PEM), 0o644)
            lines.append(f"signed secrets/{FOLDER}/{role}.crt with the test CA (demo only, {TEST_DAYS} days)")
    if not test_ca:
        lines.append(f"next (PKI team): sign secrets/{FOLDER}/<role>.csr as a client certificate (clientAuth, digitalSignature, "
                     "at most 90 days) and return the certificate followed by its intermediate CAs as "
                     f"secrets/{FOLDER}/<role>.crt, and the CA chain that AWS should trust as secrets/{FOLDER}/ca-bundle.pem")
    lines += ["next (AWS administrator, security account):", *security_commands(state)]
    lines.append(f"then: cremore-setup /project --identity install (download the signing helper first: {helper_command()})")
    return lines


def security_commands(state: dict) -> list[str]:
    """보안 계정 스택 배포와 그 출력 저장(값을 채운 명령)"""
    region = shlex.quote(state["region"])
    deploy = (f"aws cloudformation deploy --region {region} --stack-name {STACK_NAME} --template-file {SECURITY_TEMPLATE} "
              "--capabilities CAPABILITY_NAMED_IAM --parameter-overrides "
              f"\"CompanyCaBundle=$(cat {SETUP_SECRETS_DIR}/{FOLDER}/ca-bundle.pem)\" "
              f"CollectorCommonName={common_name('collector', state)} "
              f"OrganizationId={state['organization_id']}")
    save = (f"aws cloudformation describe-stacks --region {region} --stack-name {STACK_NAME} --query 'Stacks[0].Outputs' "
            f"--output json > {SETUP_SECRETS_DIR}/{FOLDER}/stack-outputs.json")
    return [deploy, save]


def _arch() -> str:
    machine = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)


def helper_command(arch: str = "") -> str:
    """이 서버의 아키텍처에 맞는 서명 도우미 받기 명령(AWS 공식 주소). 폐쇄망은 같은 파일을 회사 미러에서 받아 같은 자리에 둔다"""
    folder, _digest = HELPER.get(arch or _arch(), HELPER["x86_64"])
    return (f"curl -fsSLo {SETUP_SECRETS_DIR}/{FOLDER}/aws_signing_helper "
            f"https://rolesanywhere.amazonaws.com/releases/{HELPER_VERSION}/{folder}/Linux/Amzn2023/aws_signing_helper")


def _outputs(folder: Path) -> dict:
    try:
        rows = json.loads((folder / "stack-outputs.json").read_text(encoding="utf-8"))
        found = {row["OutputKey"]: row["OutputValue"] for row in rows}
    except (OSError, ValueError, TypeError, KeyError):
        return {}
    return found if all(isinstance(found.get(name), str) and found[name].startswith("arn:") for name in OUTPUTS) else {}


def _chain(path: Path):
    from cryptography import x509

    try:
        return x509.load_pem_x509_certificates(path.read_bytes())
    except (OSError, ValueError):
        return []


def _signed_by(child, parent) -> bool:
    from cryptography.exceptions import InvalidSignature

    try:
        child.verify_directly_issued_by(parent)
        return True
    except (ValueError, TypeError, InvalidSignature):  # 이름이 다름·키 종류가 다름·서명이 틀림
        return False


def _issued(chain, bundle) -> bool:
    """끝 개체부터 중간 CA를 차례로 지나 CA 묶음의 인증서가 서명했는지"""
    if not all(_signed_by(child, parent) for child, parent in pairwise(chain)):
        return False
    return any(chain[-1] == anchor or _signed_by(chain[-1], anchor) for anchor in bundle)


HINTS = {
    "IDENTITY_KEY_MISSING": "run: cremore-setup /project --identity request",
    "IDENTITY_CERT_MISSING": "put the certificate the PKI team signed (certificate first, then intermediate CAs) at the file named here",
    "SERVER_CERT_KEY_MISMATCH": "the certificate was not signed for this server's key: send the current <role>.csr to the PKI team again",
    "SERVER_CERT_UNSUITABLE": "ask the PKI team for a client certificate: key usage digitalSignature, extended key usage clientAuth, "
                              "not a CA, RSA 2048+ or EC P-256, SHA-256 signature",
    "SERVER_CERT_EXPIRED": "renew: get a new certificate for the same CSR, put it at <role>.crt, run --identity install again",
    "SERVER_CERT_RENEW_SOON": "renew before it expires: new certificate at <role>.crt, then --identity install",
    "SERVER_CERT_SUBJECT_UNEXPECTED": "the CN must match the CSR (cremore-<role>.<install name>); the security account stack trusts only that CN",
    "SERVER_CERT_UNREADABLE": "the file must be PEM: the certificate first, then intermediate CAs",
    "IDENTITY_CERT_CHAIN_BROKEN": "the certificate does not chain to ca-bundle.pem: add the missing intermediate CA after the certificate, "
                                  "or put the CA that signed it in ca-bundle.pem (and update the security account stack)",
    "IDENTITY_CA_BUNDLE_MISSING": "put the CA chain AWS should trust (from the PKI team) at secrets/identity/ca-bundle.pem",
    "AWS_HELPER_MISSING": "download the AWS signing helper: {helper}, then run: cremore-setup /project --identity install",
    "AWS_HELPER_UNVERIFIED": "the file is not AWS signing helper {version} for this CPU: download it again from the official address: "
                             "{helper}, then run: cremore-setup /project --identity install",
    "AWS_STACK_OUTPUTS_MISSING": "deploy the security account stack and save its outputs (commands from --identity request)",
    "IDENTITY_NOT_INSTALLED": "run: cremore-setup /project --identity install",
    "IDENTITY_FILE_PERMISSIONS": "run: cremore-setup /project --identity install (it places the received files and sets the owner "
                                 "and permissions again)",
}


def hint(code: str) -> str:
    return HINTS.get(code, "").format(helper=helper_command(), version=HELPER_VERSION)


def _role_items(folder: Path, role: str, state: dict, bundle) -> list[dict]:
    """키·인증서·사슬 판정(install 전 <역할>.crt, install 뒤에는 마운트 폴더의 certificate.pem이 같아야 한다)"""
    key_path, cert_path = folder / role / "private.pem", folder / f"{role}.crt"
    if not key_path.exists():
        return [{"state": "FAIL", "code": "IDENTITY_KEY_MISSING", "target": role}]
    if not cert_path.exists():
        return [{"state": "TODO", "code": "IDENTITY_CERT_MISSING", "target": f"secrets/{FOLDER}/{role}.crt"}]
    cert, problem = certs.load(cert_path, key_path)
    code = certs.judge(cert, role=role, problem=problem, expected_cn=common_name(role, state))
    items = [{"state": certs.STATES[code], "code": code, "target": role}]
    if certs.STATES[code] != "FAIL":
        if not bundle:
            items.append({"state": "FAIL", "code": "IDENTITY_CA_BUNDLE_MISSING", "target": f"secrets/{FOLDER}/ca-bundle.pem"})
        elif not _issued(_chain(cert_path), bundle):
            items.append({"state": "FAIL", "code": "IDENTITY_CERT_CHAIN_BROKEN", "target": role})
    return items


def _helper_item(folder: Path) -> dict:
    path = folder / "aws_signing_helper"
    if not path.is_file():
        return {"state": "TODO", "code": "AWS_HELPER_MISSING", "target": f"secrets/{FOLDER}/aws_signing_helper"}
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    expected = HELPER.get(_arch(), ("", ""))[1]
    if digest != expected:
        return {"state": "FAIL", "code": "AWS_HELPER_UNVERIFIED", "target": f"{_arch()} {digest[:12]}"}
    return {"state": "OK", "code": "AWS_HELPER_VERIFIED", "target": f"{HELPER_VERSION} {_arch()}"}


def _ready(items) -> bool:
    return not [i for i in items if i["state"] in ("FAIL", "TODO")]


def _prepare(project: Path) -> tuple[dict, list[dict], dict]:
    """install과 check가 함께 보는 것: 요청 값, 단계별 판정, 스택 출력"""
    folder, state = _folder(project), _state(project)
    bundle = _chain(folder / "ca-bundle.pem")
    items = []
    for role in roles(project):
        items += _role_items(folder, role, state, bundle)
    if "collector" in roles(project):
        items.append(_helper_item(folder))
    outputs = _outputs(folder)
    items.append({"state": "OK", "code": "AWS_STACK_OUTPUTS_READY", "target": STACK_NAME} if outputs else
                 {"state": "TODO", "code": "AWS_STACK_OUTPUTS_MISSING", "target": f"secrets/{FOLDER}/stack-outputs.json"})
    return state, items, outputs


def _env_changes(project: Path) -> dict[str, str]:
    current = values(initial_text(project))
    base = current.get("COMPOSE_FILE", "")
    if not base:
        host = re.sub(r"^.*?://(?:[^@/]*@)?([^:/?]*).*$", r"\1", current.get("CREMORE_DATABASE_URL", ""))
        base = "compose.management.yml" if host not in ("", "db") else "docker-compose.yml"
    files = [name for name in re.split(r"[:;]", base) if name]
    wanted = roles(project)
    files += [OVERLAYS[role] for role in wanted if OVERLAYS[role] not in files]
    changes = {"COMPOSE_FILE": ":".join(files), "COMPOSE_PATH_SEPARATOR": ":"}
    if "collector" in wanted:
        changes |= {"AWS_ROLES_ANYWHERE_DIRECTORY": f"./{SETUP_SECRETS_DIR}/{FOLDER}/collector",
                    "AWS_SIGNING_HELPER_PATH": f"./{SETUP_SECRETS_DIR}/{FOLDER}/aws_signing_helper",
                    "SERVER_IDENTITY_RENEWAL": current.get("SERVER_IDENTITY_RENEWAL") or "manual"}
    return changes


def _bridge(outputs: dict) -> bytes:
    """수집 쪽 credential_process 다리 설정(컨테이너 안 경로)"""
    return (json.dumps({"helper": HELPER_IN_CONTAINER, "helper_sha256": HELPER[_arch()][1],
                        "certificate": f"{MOUNT['collector']}/certificate.pem", "private_key": f"{MOUNT['collector']}/private.pem",
                        "trust_anchor_arn": outputs["TrustAnchorArn"], "profile_arn": outputs["CollectorProfileArn"],
                        "role_arn": outputs["CollectorBaseRoleArn"]}, indent=2) + "\n").encode()


def install(project: Path) -> list[str]:
    """
    받은 인증서·스택 출력·도우미를 확인하고 마운트 폴더·.env·COMPOSE_FILE을 맞춘다(다시 돌려도 같은 결과 — 갱신도 이 명령)

    Returns:
        list[str]: 한 일과 다음 명령

    Raises:
        IdentityError: 아직 할 일이 남았을 때(무엇을 어떻게 할지)
    """
    state, items, outputs = _prepare(project)
    if not _ready(items):
        raise IdentityError("not ready:\n" + "\n".join(_lines(items)))
    folder, (uid, gid) = _folder(project), run_user(project)
    wanted = roles(project)
    for role in wanted:
        mounted = folder / role
        _write(mounted / "certificate.pem", (folder / f"{role}.crt").read_bytes(), 0o444)
        _write(mounted / "private.pem", (mounted / "private.pem").read_bytes(), 0o400, uid, gid)
    if "collector" in wanted:
        mounted = folder / "collector"
        _write(mounted / "roles-anywhere.json", _bridge(outputs), 0o444)
        _write(mounted / "aws-config", (project / AWS_CONFIG_TEMPLATE).read_bytes(), 0o444)
        helper = folder / "aws_signing_helper"
        give_to(helper, 0, 0)
        helper.chmod(0o555)
    for role in wanted:
        give_to(folder / role, uid, gid)
        (folder / role).chmod(0o500)
    env, owner = project / ENV_FILE, project.stat()
    changes = _env_changes(project)
    write_private(env, put(initial_text(project), changes), owner.st_uid, owner.st_gid)
    helm = helm_values(state, outputs)
    (folder / "helm-values.yaml").write_text(helm, encoding="utf-8")
    member = ("next (AWS administrator): deploy the account role to each target account with the command from the console "
              "(Integrations > AWS > copy role settings), with "
              f"CollectorBaseRoleArn={outputs['CollectorBaseRoleArn']}")
    return [f"placed secrets/{FOLDER}/{role}/ (owner {uid}, key 0400)" for role in wanted] + [
        ".env " + ", ".join(sorted(changes)), f"Kubernetes values: secrets/{FOLDER}/helm-values.yaml", member,
        "next: docker compose up -d, then sh ./install.sh --check"]


def helm_values(state: dict, outputs: dict) -> str:
    """같은 값의 Helm serverIdentity(회사 발급자는 설치마다 다르므로 issuerRef는 비운다 — 그러면 같은 이름의 Secret을 넣는다)"""
    return (f"serverIdentity:\n  installName: {state['install_name']}\n  spiffeDomain: {state['domain']}\n"
            f"  collector:\n    enabled: true\n    rolesAnywhere:\n"
            f"      trustAnchorArn: {outputs['TrustAnchorArn']}\n      profileArn: {outputs['CollectorProfileArn']}\n"
            f"      roleArn: {outputs['CollectorBaseRoleArn']}\n")


def _installed(project: Path) -> list[dict]:
    """마운트 폴더의 파일·주인·권한과 .env가 install이 맞춘 그대로인지"""
    folder, (uid, _gid) = _folder(project), run_user(project)
    expected = {"certificate.pem": (0o444, 0), "private.pem": (0o400, uid)}
    items = []
    for role in roles(project):
        files = dict(expected) | ({"roles-anywhere.json": (0o444, 0), "aws-config": (0o444, 0)} if role == "collector" else {})
        wrong = []
        for name, (mode, owner) in files.items():
            path = folder / role / name
            if not path.is_file():
                wrong.append(f"{name} missing")
                continue
            info = path.stat()
            if os.name == "posix" and (info.st_mode & 0o777 != mode or info.st_uid != owner):
                wrong.append(f"{name} {oct(info.st_mode & 0o777)} owner {info.st_uid} (want {oct(mode)} owner {owner})")
        if (folder / f"{role}.crt").is_file() and (folder / role / "certificate.pem").is_file() \
                and (folder / f"{role}.crt").read_bytes() != (folder / role / "certificate.pem").read_bytes():
            wrong.append("certificate.pem is older than the received certificate")
        # 다시 받은 도우미는 받은 사람의 파일이다(서비스의 다리가 root 0555가 아니면 쓰지 않는다)
        helper = folder / "aws_signing_helper"
        if role == "collector" and os.name == "posix" and helper.is_file() \
                and ((info := helper.stat()).st_mode & 0o777 != 0o555 or info.st_uid != 0):
            wrong.append(f"aws_signing_helper {oct(info.st_mode & 0o777)} owner {info.st_uid} (want 0o555 owner 0)")
        if wrong:
            items.append({"state": "FAIL", "code": "IDENTITY_FILE_PERMISSIONS", "target": f"{role}: " + "; ".join(wrong)})
        else:
            items.append({"state": "OK", "code": "IDENTITY_FILES_READY", "target": f"{role} (owner {uid})"})
    current, wanted = values(initial_text(project)), _env_changes(project)
    stale = sorted(name for name, value in wanted.items() if current.get(name) != value)
    items.append({"state": "FAIL", "code": "IDENTITY_NOT_INSTALLED", "target": ".env " + ", ".join(stale)} if stale else
                 {"state": "OK", "code": "IDENTITY_INSTALLED", "target": ".env COMPOSE_FILE"})
    return items


def check(project: Path) -> list[dict]:
    """
    단계마다 판정(파일을 바꾸지 않는다). 요청을 하지 않은 설치는 항목이 없다

    Returns:
        list[dict]: {state, code, target, hint}
    """
    if not (_folder(project) / "identity.json").exists():
        return []
    _, items, _outputs = _prepare(project)
    if _ready(items):
        items += _installed(project)
    return [{**item, "hint": hint(item["code"]) if item["state"] != "OK" else ""} for item in items]


def _lines(items) -> list[str]:
    out = []
    for item in items:
        out.append(" ".join(part for part in (item["state"], item["code"], item["target"]) if part))
        if item["state"] != "OK" and (text := item.get("hint") or hint(item["code"])):
            out.append(f"  -> {text}")
    return out


def check_lines(project: Path) -> list[str]:
    """설치 스크립트가 옮기는 점검 줄(<상태> <코드> <대상>)과 그 아래 고칠 방법 줄(두 칸 들여쓰기)"""
    return _lines(check(project))
