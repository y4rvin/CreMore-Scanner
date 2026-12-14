"""
사용자 정의 규칙의 신원 저장소

규칙(custom_rules)은 이름이 겹치지 않게 만들고, 만든 뒤 바뀌지 않는 자격증명 유형(credential_type) 별칭을 설정 행에 고정한다
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager

from sqlalchemy import (
    bindparam,
    select,
)

from cremore.engine.model.domain_model import (
    CustomRule,
)
from cremore.engine.store.configuration_store import ConfigurationStore
from cremore.engine.store.record_store import RecordStore, to_model
from cremore.engine.store.schema import (
    custom_rules,
)
from cremore.engine.store.settings_store import LOCK_RECORD_QUERY
from cremore.engine.store.transaction import bind_engine
from cremore.utils.database import Database

SELECT_RULE_ID_BY_NAME_QUERY = select(custom_rules.c.id).where(
    custom_rules.c.name == bindparam("name")
)

SELECT_RULES_QUERY = select(custom_rules).order_by(custom_rules.c.created_at)



class RuleStore:
    """사용자 정의 규칙 신원을 소유하는 저장소"""

    def __init__(self, engine):
        self.engine = engine
        self.records = RecordStore(engine)

    @contextmanager
    def _locked(self, key):
        """규칙과 그 고정 신원을 하나의 공유 트랜잭션으로 보호"""
        with self.engine.begin() as conn:
            Database.execute(conn, LOCK_RECORD_QUERY, {"record_key": key})
            yield RuleStore(bind_engine(conn))

    def create_rule(self, rule: CustomRule) -> CustomRule:
        """
        사용자 정의 규칙 만들기(같은 이름이 있으면 ValueError)

        Args:
            rule: CustomRule

        Returns:
            CustomRule: 저장된 규칙
        """
        from cremore.engine.detection.custom_rule_engine import custom_credential_type

        with self._locked(f"custom-rule-name:{rule.name}") as store:
            with store.engine.connect() as conn:
                if Database.execute(
                    conn, SELECT_RULE_ID_BY_NAME_QUERY, {"name": rule.name}
                ).first():
                    raise ValueError(f"rule {rule.name!r} already exists")
            saved = store.records.create(custom_rules, CustomRule, rule)
            saved.credential_type = custom_credential_type(str(saved.id))
            ConfigurationStore(store.engine).put_setting(
                f"custom-rule-identity:{saved.id}",
                {"credential_type": saved.credential_type},
                rule.updated_by or "system",
            )
            return saved

    def list_rules(self) -> list[CustomRule]:
        """
        모든 사용자 정의 규칙(만든 순서)

        Returns:
            list[CustomRule]: 규칙 목록
        """
        with self.engine.connect() as conn:
            rows = Database.rows(conn, SELECT_RULES_QUERY)
        aliases = {
            row["key"]: row["value"]["credential_type"]
            for row in ConfigurationStore(self.engine).list_settings("custom-rule-identity:")
        }
        return [self._rule_identity(to_model(CustomRule, dict(r)), aliases) for r in rows]

    @staticmethod
    def _rule_identity(rule, aliases):
        """규칙에 고정된 credential_type 별칭을 붙임(별칭이 없으면 이름에서 파생)"""
        from cremore.engine.detection.custom_rule_engine import custom_credential_type

        if rule is not None:
            # 자격증명·finding은 이관하지 않는다: 첫 수정 때 예전 이름 파생 별칭을 고정한다.
            rule.credential_type = aliases.get(
                f"custom-rule-identity:{rule.id}"
            ) or custom_credential_type(rule.name)
        return rule

    def get_rule(self, rule_id: uuid.UUID) -> CustomRule | None:
        """
        사용자 정의 규칙 하나

        Args:
            rule_id: 규칙 ID

        Returns:
            CustomRule | None: 규칙, 없으면 None
        """
        rule = self.records.get(custom_rules, CustomRule, rule_id)
        key = f"custom-rule-identity:{rule_id}"
        alias = ConfigurationStore(self.engine).get_setting(key)
        return self._rule_identity(rule, {key: alias["value"]["credential_type"]} if alias else {})

    def update_rule(self, rule_id: uuid.UUID, **changes) -> CustomRule | None:
        """
        사용자 정의 규칙 필드 변경

        Args:
            rule_id: 규칙 ID
            **changes: 바꿀 필드

        Returns:
            CustomRule | None: 바뀐 규칙, 없으면 None
        """

        with self._locked(f"custom-rule-identity:{rule_id}") as store:
            current = store.get_rule(rule_id)
            if current is None:
                return None
            ConfigurationStore(store.engine).put_setting(
                f"custom-rule-identity:{rule_id}",
                {"credential_type": current.credential_type},
                changes.get("updated_by") or "system",
            )
            updated = store.records.update(custom_rules, CustomRule, rule_id, changes)
            updated.credential_type = current.credential_type
            return updated

    def delete_rule(self, rule_id: uuid.UUID) -> bool:
        """
        사용자 정의 규칙 삭제

        Args:
            rule_id: 규칙 ID

        Returns:
            bool: 지웠으면 True
        """
        return self.records.delete(custom_rules, rule_id)
