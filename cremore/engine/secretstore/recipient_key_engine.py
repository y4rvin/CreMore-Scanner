"""수신자 공개키·개인키에 묶인 v3 봉투의 암호 처리.

1. 수신자 정책 파일을 검증한다.
2. binding에 묶인 키로 봉인·개봉한다.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cremore.engine.secretstore.sealed_secret_error import SealedSecretError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

V3_PREFIX = "sealed:v3:"


_INFO = b"cremore/connector-envelope/v3"


MAX_REFERENCE = 196608


_MAX_FILE = 4 * 1024 * 1024
# 격리 설치의 collector
PURPOSES = ("collector",)


def _json(value):
    """정렬된 키의 ASCII JSON 바이트(헤더·binding 비교용)

    Args:
        value: 직렬화하거나 해석할 값.

    Returns:
        bytes: 키를 정렬한 ASCII JSON.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _b64(value):
    """base64url 문자열

    Args:
        value: 직렬화하거나 해석할 값.

    Returns:
        str: 패딩 없는 base64url 값.
    """
    return base64.urlsafe_b64encode(value).decode("ascii")


def _decode(value):
    """base64url 문자열을 엄격하게 바이트로

    Args:
        value: 직렬화하거나 해석할 값.

    Returns:
        bytes: 형식을 검증한 원래 바이트.
    """
    return base64.b64decode(value.encode("ascii"), altchars=b"-_", validate=True)


def _key_id(key):
    """공개키 SPKI DER의 SHA-256 앞 32자

    Args:
        key: 식별할 RSA 공개키 또는 개인키.

    Returns:
        str: 공개키 SPKI DER 해시의 앞 32자리.
    """
    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()[:32]


def _read_json(path):
    """키 파일(4 MiB 이하, version 1 JSON)을 읽음, 맞지 않으면 SEALING_KEY_FILE_INVALID

    Args:
        path: 개인정보 키 파일 경로.

    Returns:
        dict: 버전·크기를 검사한 키 파일 내용.
    """
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(_MAX_FILE + 1)
        if len(raw) > _MAX_FILE:
            raise ValueError
        value = json.loads(raw)
        if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1:
            raise ValueError
        return value
    except (OSError, ValueError, TypeError):
        logger.warning("_read_json: handled exception", exc_info=True, extra=STACK_ONLY)
        raise SealedSecretError("SEALING_KEY_FILE_INVALID") from None


class RecipientKeys:
    """
    배포가 가진 공개 수신자 정책과 이 프로세스의 개인키만

    Args:
        recipients: 수신자 목록 ([{purpose, provider, authority, public_keys}], 첫 공개키가 현재 키)
        private_keys: 이 프로세스에 배정된 개인키 PEM
    """

    def __init__(self, recipients, private_keys=()):
        self.recipients = {}
        self.private = {}
        self.public = {}
        self.key_bindings = {}
        try:
            if not isinstance(recipients, list) or not 1 <= len(recipients) <= 4096:
                raise ValueError
            for entry in recipients:
                binding = {key: entry[key] for key in ("purpose", "provider", "authority")}
                if (binding["purpose"] not in PURPOSES or not isinstance(binding["provider"], str)
                        or not isinstance(binding["authority"], dict) or not all(isinstance(v, str) for v in binding["authority"].values())):
                    raise ValueError
                encoded = _json(binding)
                if encoded in self.recipients:
                    raise ValueError
                ids = []
                values = entry["public_keys"]
                if not isinstance(values, list) or not 1 <= len(values) <= 8:
                    raise ValueError
                for pem in values:
                    key = serialization.load_pem_public_key(pem.encode("ascii"))
                    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 3072:
                        raise ValueError
                    kid = _key_id(key)
                    # 개인키를 여러 인증 주체에 다시 쓰면 의도한 경계가 사라진다
                    if kid in self.key_bindings and self.key_bindings[kid] != encoded:
                        raise ValueError
                    self.public[kid], self.key_bindings[kid] = key, encoded
                    ids.append(kid)
                self.recipients[encoded] = tuple(ids)
            if not isinstance(private_keys, (list, tuple)) or len(private_keys) > 4096:
                raise ValueError
            for pem in private_keys:
                key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
                if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 3072:
                    raise ValueError
                kid = _key_id(key.public_key())
                if kid not in self.public or kid in self.private:
                    raise ValueError
                self.private[kid] = key
        except (ValueError, TypeError, KeyError, AttributeError):
            logger.debug("__init__: handled exception", exc_info=True, extra=STACK_ONLY)
            raise SealedSecretError("SEALING_RECIPIENT_POLICY_INVALID") from None

    @classmethod
    def from_files(cls, public_file, private_file=""):
        """
        수신자 공개키 파일과 개인키 파일로 만듦

        Args:
            public_file: 공개 수신자 정책 파일 경로
            private_file: 개인키 파일 경로 (없으면 열 수 없는 키 묶음)

        Returns:
            RecipientKeys: 키 묶음
        """
        public = _read_json(public_file)
        private = _read_json(private_file) if private_file else {}
        return cls(public.get("recipients"), private.get("private_keys", []))

    def seal(self, fields, binding):
        """
        값 묶음을 binding 묶음의 현재 공개키로 봉인(sealed:v3)

        Args:
            fields: 봉인할 값 묶음
            binding: credential_binding의 결과

        Returns:
            str: sealed:v3 참조, 수신자가 없으면 SEALING_RECIPIENT_NOT_CONFIGURED, 너무 크면 CREDENTIAL_TOO_LARGE
        """
        encoded = _json(binding)
        ids = self.recipients.get(encoded)
        if not ids:
            raise SealedSecretError("SEALING_RECIPIENT_NOT_CONFIGURED")
        kid = ids[0]
        header = _json({"key": kid, "binding": binding})
        key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
        wrapped = self.public[kid].encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                           algorithm=hashes.SHA256(), label=_INFO + header))
        cipher = AESGCM(key).encrypt(nonce, _json(fields), _INFO + header + wrapped)
        ref = V3_PREFIX + ".".join(_b64(part) for part in (header, wrapped, nonce + cipher))
        if len(ref) > MAX_REFERENCE:
            raise SealedSecretError("CREDENTIAL_TOO_LARGE")
        return ref

    def can_open(self, binding):
        """
        이 프로세스가 바로 이 묶음의 개인키를 하나라도 가졌는지

        Args:
            binding: credential_binding의 결과

        Returns:
            bool: 열 수 있으면 True
        """
        return any(kid in self.private for kid in self.recipients.get(_json(binding), ()))

    def group_id(self, binding):
        """
        binding 묶음의 고정 id

        Args:
            binding: credential_binding의 결과

        Returns:
            str: SHA-256 앞 32자
        """
        return hashlib.sha256(_json(binding)).hexdigest()[:32]


    def open(self, ref, binding):
        """
        binding이 맞을 때만 sealed:v3 봉투를 엶

        Args:
            ref: sealed:v3 참조
            binding: 현재 연결로 만든 binding (필수)

        Returns:
            dict: 봉인한 값 묶음. binding이 다르면 CREDENTIAL_BINDING_MISMATCH, 개인키가 없으면
                CREDENTIAL_PRIVATE_KEY_UNAVAILABLE, 형식이 틀리면 CREDENTIAL_ENVELOPE_INVALID
        """
        if binding is None:
            raise SealedSecretError("CREDENTIAL_BINDING_REQUIRED")
        try:
            if not isinstance(ref, str) or not ref.startswith(V3_PREFIX) or len(ref) > MAX_REFERENCE:
                raise ValueError
            header, wrapped, body = (_decode(part) for part in ref[len(V3_PREFIX):].split("."))
            subject = json.loads(header)
            encoded = _json(binding)
            kid = subject["key"]
            if _json(subject["binding"]) != encoded or kid not in self.recipients.get(encoded, ()):
                raise SealedSecretError("CREDENTIAL_BINDING_MISMATCH")
            key = self.private.get(kid)
            if key is None:
                raise SealedSecretError("CREDENTIAL_PRIVATE_KEY_UNAVAILABLE")
            aes = key.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                  algorithm=hashes.SHA256(), label=_INFO + header))
            data = json.loads(AESGCM(aes).decrypt(body[:12], body[12:], _INFO + header + wrapped))
            if not isinstance(data, dict) or not data:
                raise ValueError
            return data
        except SealedSecretError:
            raise
        except (ValueError, TypeError, KeyError, InvalidTag):
            logger.debug("open: handled exception", exc_info=True, extra=STACK_ONLY)
            raise SealedSecretError("CREDENTIAL_ENVELOPE_INVALID") from None


def seal_to(public_pem: str, binding: dict, fields: dict) -> str:
    """
    등록한 공개키 하나로 봉인(구역 작업자 secret_envelope, 차단 필터 K_g·t_g)

    Args:
        public_pem: 수신자 공개키 PEM(RSA-3072 이상)
        binding: {purpose, provider, authority}
        fields: 봉인할 값 묶음

    Returns:
        str: sealed:v3 참조
    """
    return RecipientKeys([{**binding, "public_keys": [public_pem]}]).seal(fields, binding)
