"""
발급 자격증명 목록 수집(노출 finding과 별개)

JOB_KIND는 AWS schema 1 인벤토리 작업, METADATA_JOB_KIND는 schema 2 SaaS·클라우드 메타데이터 수집 작업의 kind다.
SUPERSEDED_REASON은 연결 설정(판)이 바뀌어 새 수집으로 이어진 이전 판 수집이 끝나며 남기는 코드다. 그 작업·실행은
"대체됨"이고 실패로 세지 않는다(수집·탐지 현황의 실패 수, 연결의 최근 시도, 운영 상태의 작업 실패).
"""

JOB_KIND = "aws-credential-inventory"
METADATA_JOB_KIND = "provider-metadata-inventory"
SUPERSEDED_REASON = "CONNECTION_REVISION_CONFLICT"
