"""
db-upgrade 단계의 DDL·UPDATE 문장 상수

단계 목록·실행 루프·감사는 cremore/service/schema_upgrade_service.py가 가진다. 여기에는 문장만 둔다(engine은 service를
모른다). 표·열 이름은 상수뿐이고 외부 입력이 아니다. 지운 표의 이름은 그 표를 지우는 단계에만 남는다.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from cremore.engine.store.schema import installation_settings

# 새 설치의 schema_revision: 이미 있으면 그대로 둔다
INSERT_REVISION_QUERY = pg_insert(installation_settings).on_conflict_do_nothing(index_elements=["key"])

# 표를 지우는 단계가 지울 옛 표 이름과, 이름을 바꾸는 단계의 옛 이름 -> 새 이름. 그 단계를 더할 때 채운다
# ownership_reviews: 2단계 retire_assignment가 지운다(담당자 배정을 뺀 판)
RETIRED_TABLES: tuple[str, ...] = ("ownership_reviews",)
RENAMED_TABLES: dict[str, str] = {}

# 2단계 retire_assignment: 담당자 배정이 쓰던 표·열과, 지우기 전에 세는 버릴 행 수
COUNT_OWNERSHIP_REVIEWS_QUERY = text("SELECT count(*) FROM ownership_reviews")
DROP_OWNERSHIP_REVIEWS_QUERY = text("DROP TABLE IF EXISTS ownership_reviews")
COUNT_FINDINGS_ASSIGNED_QUERY = text("SELECT count(*) FROM findings WHERE assigned_to IS NOT NULL")
DROP_FINDINGS_ASSIGNED_TO_QUERY = text("ALTER TABLE findings DROP COLUMN IF EXISTS assigned_to")
