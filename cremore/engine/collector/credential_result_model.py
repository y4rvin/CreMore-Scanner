"""설정한 연결 자격증명의 확인 결과: 안전하게 남길 수 있는 근거만 담는다"""
import datetime as dt
from dataclasses import dataclass, field

ACTIVE, REJECTED, INDETERMINATE = "ACTIVE", "REJECTED", "INDETERMINATE"

@dataclass(frozen=True)
class CredentialCheck:
    """연결 자격증명 확인 결과"""

    status: str  # ACTIVE | REJECTED | INDETERMINATE
    owner: str = ""
    owner_id: str = ""  # 소유자의 불변 숫자 ID(GitHub 개인 토큰의 GET /user id — 아는 SaaS·클라우드만). 로그인 이름은 바뀔 수 있다
    workspace: str = ""
    scopes: tuple[str, ...] = ()
    error: str = ""  # 짧은 안전한 표시(HTTP 상태·예외 클래스), 메시지는 넣지 않는다
    detail: dict = field(default_factory=dict)

    def as_evidence(self, checked_at: str) -> dict:
        """
        저장할 근거 dict로 바꿈

        GitHub App 연결이면 자격증명 방식·갱신 가능 여부를 함께 남긴다. 시간대가 있는 만료 시각(detail의 expires_at — GitHub
        App 설치 토큰, GitLab 수집 토큰 자신의 만료일)은 UTC로 바꿔 남긴다.

        Args:
            checked_at: 확인 시각(ISO 8601)

        Returns:
            dict: status·owner·workspace·scopes·error·checked_at (소유자 숫자 ID를 알면 owner_id, 만료를 알면 expires_at,
                GitHub App이면 credential_mode·refresh_supported도)
        """
        evidence = {"status": self.status, "owner": self.owner, "workspace": self.workspace,
                    "scopes": list(self.scopes), "error": self.error, "checked_at": checked_at}
        if self.owner_id:
            evidence["owner_id"] = self.owner_id
        if self.detail.get("credential_mode") == "GITHUB_APP":
            evidence["credential_mode"] = self.detail["credential_mode"]
            evidence["refresh_supported"] = self.detail.get("refresh_supported") is True
        expires_at = self.detail.get("expires_at")
        if isinstance(expires_at, str) and len(expires_at) <= 64:
            try:
                parsed = dt.datetime.fromisoformat(expires_at)
            except ValueError:
                parsed = None
            if parsed and parsed.tzinfo:
                evidence["expires_at"] = parsed.astimezone(dt.UTC).isoformat()
        return evidence
