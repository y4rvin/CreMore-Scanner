"""
승인된 데이터베이스 인벤토리(RDS·Redshift 관리형 비밀의 메타데이터, Lightsail 마스터 비밀번호)

RDS·Redshift는 관리형 비밀을 쓰는 데이터베이스마다 비밀 ARN·상태의 맥락 행만 남기고 비밀 값은 읽지 않는다.
Lightsail 비밀번호는 메모리에서 지문만 만들고 지운다(발급 근거 ISSUED). 리소스가 읽는 사이에 바뀌면
DATABASE_RESOURCE_CHANGED로 멈춘다.
"""
from __future__ import annotations

import re

from cremore.config import (
    AWS_DATABASE_INVENTORY_PAGE_SIZE,
)

OPERATIONS = {
    "rds_managed_passwords": "LIST_RDS_MANAGED_PASSWORDS",
    "redshift_managed_passwords": "LIST_REDSHIFT_MANAGED_PASSWORDS",
    "lightsail_passwords": "LIST_LIGHTSAIL_PASSWORDS",
}
SERVICES = {"rds_managed_passwords": "rds", "redshift_managed_passwords": "redshift",
            "lightsail_passwords": "lightsail"}


def _arn(run, value, region, service, resource):
    """value가 이 실행 계정·리전의 service ARN이고 리소스 부분이 resource 정규식과 맞는지 확인"""
    from cremore.engine.aws.inventory_value_engine import partition

    prefix = f"arn:{partition(region)}:{service}:{region}:{run.account}:"
    if not isinstance(value, str) or len(value) > 1800 or not value.startswith(prefix):
        raise ValueError("DATABASE_RESOURCE_MISMATCH")
    if not re.fullmatch(resource, value[len(prefix):]):
        raise ValueError("DATABASE_RESOURCE_MISMATCH")
    return value


def _parent(run, arn):
    """읽는 도중에도 상위 리소스(데이터베이스) ARN이 승인 범위 안인지 확인"""
    if not run.approved(arn):
        raise ValueError("DATABASE_RESOURCE_NOT_APPROVED")


def _rds_identity(run, row, region, cluster):
    """RDS 인스턴스·클러스터 행에서 (ARN, 이름, 관리형 비밀 ARN, 비밀 상태)를 검증해 꺼냄"""
    kind = "DBCluster" if cluster else "DBInstance"
    name = row[kind + "Identifier"]
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,62}", name):
        raise ValueError("DATABASE_NAME_INVALID")
    arn = _arn(run, row[kind + "Arn"], region, "rds", ("cluster:" if cluster else "db:") + re.escape(name))
    secret = row.get("MasterUserSecret") or {}
    return arn, name, secret.get("SecretArn", ""), secret.get("SecretStatus", "")


def _redshift_identity(run, row, region, serverless):
    """Redshift 클러스터·serverless 행에서 _rds_identity와 같은 모양의 값을 검증해 꺼냄 (상태는 빈 문자열)"""
    from cremore.engine.aws.inventory_value_engine import partition

    name = row["namespaceName" if serverless else "ClusterIdentifier"]
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name):
        raise ValueError("DATABASE_NAME_INVALID")
    if serverless:
        arn = _arn(run, row["namespaceArn"], region, "redshift-serverless",
                   r"namespace/[a-f0-9-]{36}")
        if arn.rsplit("/", 1)[-1] != row.get("namespaceId"):
            raise ValueError("DATABASE_RESOURCE_MISMATCH")
        return arn, name, row.get("adminPasswordSecretArn", ""), ""
    arn = f"arn:{partition(region)}:redshift:{region}:{run.account}:cluster:{name}"
    return arn, name, row.get("MasterPasswordSecretArn", ""), ""


def _managed(run, region, identity, owner):
    """관리형 비밀을 쓰는 데이터베이스 하나의 맥락 행(비밀 ARN·상태)을 남김. 비밀 값은 읽지 않는다"""
    arn, name, secret, status = identity
    if not run.approved(arn):
        return
    if secret:
        _arn(run, secret, region, "secretsmanager", r"secret:[A-Za-z0-9/_+=.@!-]+-[A-Za-z0-9]{6}")
    run.add(reference=arn, region=region, evidence="RESOURCE", identifier=name,
            credential_type="AWS_RDS_MANAGED_SECRET" if owner == "rds" else "AWS_REDSHIFT_MANAGED_SECRET",
            aws_resource={"name": name, "parent_arn": arn, "resource_arn": arn,
                          "secret_arn": secret, "value_status": "NOT_READ",
                          "status": status if status in {"active", "creating", "rotating", "impaired"} else ""})


def _rds(run, client, region, now):
    """RDS 인스턴스와 클러스터의 관리형 마스터 비밀 메타데이터"""
    def listing(cluster):
        method = client.describe_db_clusters if cluster else client.describe_db_instances
        field = "DBClusters" if cluster else "DBInstances"
        for row in run.pages(method, field, "Marker", "Marker", MaxRecords=AWS_DATABASE_INVENTORY_PAGE_SIZE):
            run.row(lambda row=row: _managed(run, region, _rds_identity(run, row, region, cluster), "rds"))
    run.listing(lambda: listing(False))
    run.listing(lambda: listing(True))


def _redshift(run, client, region, now):
    """Redshift 클러스터와 serverless 네임스페이스의 관리형 관리자 비밀 메타데이터"""
    def provisioned():
        for row in run.pages(client.describe_clusters, "Clusters", "Marker", "Marker", MaxRecords=AWS_DATABASE_INVENTORY_PAGE_SIZE):
            run.row(lambda row=row: _managed(run, region, _redshift_identity(run, row, region, False), "redshift"))

    def serverless():
        client = run.client_for("redshift-serverless", region)
        for row in run.pages(client.list_namespaces, "namespaces", "nextToken", "nextToken", maxResults=AWS_DATABASE_INVENTORY_PAGE_SIZE):
            run.row(lambda row=row: _managed(run, region, _redshift_identity(run, row, region, True), "redshift"))
    run.listing(provisioned)
    run.listing(serverless)


def _lightsail_identity(run, row, region):
    """Lightsail 데이터베이스 행의 ARN·이름·리전·종류를 검증해 (ARN, 이름, 마스터 사용자)를 꺼냄"""
    name = row["name"]
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,253}[A-Za-z0-9_]", name):
        raise ValueError("DATABASE_NAME_INVALID")
    arn = _arn(run, row["arn"], region, "lightsail", r"RelationalDatabase/[A-Za-z0-9-]{1,128}")
    if row.get("resourceType") != "RelationalDatabase" or (row.get("location") or {}).get("regionName") != region:
        raise ValueError("DATABASE_RESOURCE_MISMATCH")
    return arn, name, row.get("masterUsername")


def _lightsail(run, client, region, now):
    """Lightsail 데이터베이스마다 CURRENT·PREVIOUS·PENDING 마스터 비밀번호의 지문(앞뒤로 리소스를 다시 확인)"""
    from cremore.engine.aws.inventory_value_engine import timestamp_text

    def database(row):
        arn, name, username = _lightsail_identity(run, row, region)
        if not run.approved(arn):
            return
        resource = {"name": name, "parent_arn": arn, "resource_arn": arn}

        def detail():
            _parent(run, arn)
            response = run.call(client.get_relational_database, relationalDatabaseName=name)
            _parent(run, arn)
            if _lightsail_identity(run, response["relationalDatabase"], region) != (arn, name, username):
                raise ValueError("DATABASE_RESOURCE_CHANGED")

        def version(stage):
            version_state = {"CURRENT": "CURRENT", "PREVIOUS": "PREVIOUS", "PENDING": "UNKNOWN"}[stage]
            _parent(run, arn)
            run.add(reference=arn, region=region, evidence="RESOURCE", credential_type="AWS_LIGHTSAIL_DATABASE",
                    identifier=name[:128], version=stage, version_state=version_state,
                    aws_resource={**resource, "version_stage": stage, "value_status": "NOT_READ"})
            detail()
            _parent(run, arn)
            response = run.call(client.get_relational_database_master_user_password,
                                relationalDatabaseName=name, passwordVersion=stage)
            _parent(run, arn)
            password = response.pop("masterUserPassword", None)
            detail()
            digest, key_id = run.value(password)
            del password
            run.add(reference=arn, region=region, evidence="ISSUED", credential_type="AWS_LIGHTSAIL_DB_PASSWORD",
                    identifier=name[:128], version=stage,
                    version_state=version_state,
                    state="Active" if stage == "CURRENT" else "UNKNOWN", created_at=timestamp_text(response.get("createdAt")),
                    issuer_value_fingerprint=digest, issuer_value_key_id=key_id,
                    aws_resource={**resource, "version_stage": stage, "value_status": "AVAILABLE"})
        for stage in ("CURRENT", "PREVIOUS", "PENDING"):
            run.row(version, stage)
    for row in run.pages(client.get_relational_databases, "relationalDatabases", "pageToken", "nextPageToken"):
        run.row(database, row)


COLLECTORS = {"rds_managed_passwords": _rds, "redshift_managed_passwords": _redshift,
              "lightsail_passwords": _lightsail}
