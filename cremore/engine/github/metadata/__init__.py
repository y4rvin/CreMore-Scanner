"""
공통 runtime이 쓰는 GitHub 조직·Enterprise 자격증명 메타데이터 수집

조직 수집기의 소스별 읽기와 Enterprise 수집의 작업 그래프·감사 로그 기간·이어 받는 페이지 처리를 쓰고,
실행·저장·인증은 제품이 맡는다. 호스트 처리는 콘텐츠 수집과 같은 host_engine을 쓰므로
GitHub.com·GHES·ghe.com을 콘텐츠와 똑같이 메타데이터에서도 지원한다.
"""

from cremore.config import (
    GITHUB_API_VERSION,
    GITHUB_METADATA_API_VERSION,
)

# SOURCE_COMMIT·CONTRACT_VERSION은 수집 행의 provenance에 찍히고, 행 검증은 값이 다른 행을 받지 않는다
SOURCE_COMMIT = "bfb97fb1f6147439904045824fa1a756c2768655"
API_VERSION = GITHUB_METADATA_API_VERSION
# GitHub Enterprise Server 3.20 이하가 받는 유일한 버전 (문서: rest/about-the-rest-api/api-versions)
SERVER_API_VERSION = GITHUB_API_VERSION
NATIVE_SCHEMA = "1"
CONTRACT_VERSION = "github.1"
