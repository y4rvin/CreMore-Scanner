"""CloudTrail 조회 방식에 독립적인 기법과 완료 상태 요약.

1. 관측한 API 호출의 기법 이름을 고정한다.
2. 전체 리전의 완료 상태와 기법 집계를 계산한다.
"""

TECHNIQUE_REVISION = "cremore-observed-call-techniques-v1"
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1087.004": ("Account Discovery: Cloud Account", (
        "GetCallerIdentity", "ListUsers", "ListRoles", "ListGroups", "ListAccessKeys",
        "GetAccountSummary", "GetAccountAuthorizationDetails", "ListAccounts", "DescribeOrganization")),
    "T1580": ("Cloud Infrastructure Discovery", (
        "DescribeInstances", "DescribeRegions", "DescribeVpcs", "DescribeSecurityGroups",
        "DescribeSnapshots", "DescribeImages", "DescribeDBInstances", "ListFunctions", "ListClusters")),
    "T1619": ("Cloud Storage Object Discovery", (
        "ListBuckets", "ListObjects", "ListObjectsV2", "ListObjectVersions", "GetBucketAcl", "GetBucketPolicy")),
    "T1098.001": ("Account Manipulation: Additional Cloud Credentials", (
        "CreateAccessKey", "CreateUser", "CreateLoginProfile", "UpdateLoginProfile", "CreateRole",
        "AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy", "PutRolePolicy", "AddUserToGroup",
        "UpdateAssumeRolePolicy", "CreateServiceSpecificCredential", "CreateVirtualMFADevice")),
    "T1555.006": ("Credentials from Password Stores: Cloud Secrets Management Stores", (
        "GetSecretValue", "BatchGetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath")),
    "T1562.008": ("Impair Defenses: Disable or Modify Cloud Logs", (
        "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs",
        "DeleteDetector", "StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteLogGroup")),
    "T1537": ("Transfer Data to Cloud Account", (
        "ModifySnapshotAttribute", "ModifyImageAttribute", "SharedSnapshotCopyInitiated",
        "PutBucketPolicy", "PutBucketAcl")),
    "T1530": ("Data from Cloud Storage", ("GetObject", "CopyObject", "SelectObjectContent")),
}


def finish_view(snapshot):
    """
    스냅샷의 리전 수·수집 상태·기법 요약을 다시 계산

    Args:
        snapshot: 사용 스냅샷 (summary 포함)

    Returns:
        dict: 같은 스냅샷 (COMPLETE는 모든 리전과 리전 발견이 COMPLETE일 때, 범위가 없거나 모두 실패면 FAILED)
    """
    coverage = snapshot["coverage"]
    for status, field in (("COMPLETE", "regions_complete"), ("FAILED", "regions_failed"), ("CAPPED", "regions_capped")):
        snapshot[field] = sum(row["status"] == status for row in coverage)
    snapshot["collection_status"] = (
        "COMPLETE" if coverage and all(row["status"] == "COMPLETE" for row in coverage)
        and snapshot["region_discovery_status"] == "COMPLETE" else
        "FAILED" if not coverage or all(row["status"] == "FAILED" for row in coverage) else "PARTIAL")
    summary = snapshot["summary"]
    snapshot["techniques"] = {"revision": TECHNIQUE_REVISION, "total_events": summary["events"],
                              "classified_events": sum(summary["techniques"].values()),
                              "observed": [{"technique_id": key, "technique_name": TECHNIQUES[key][0], "events": count}
                                           for key, count in sorted(summary["techniques"].items(), key=lambda row: (-row[1], row[0]))]}
    return snapshot
