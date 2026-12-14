"""AWS 기능별 수집 권한 계약."""

from __future__ import annotations


def _permissions(actions, credential="collect_role", **qualifiers):
    return [{"id": action, "label": action, "label_ko": action, "credential": credential, **qualifiers}
            for action in actions.split()]


_ASSUME = _permissions("sts:AssumeRole")
_BASE = [*_ASSUME, *_permissions("organizations:ListAccounts", conditional=True)]

CONTRACTS = [{
    "provider": "aws",
    "editions": [{"id": "cloud", "label": "AWS", "label_ko": "AWS"}],
    "credentials": [
        {"id": "collect_role", "use": "read", "method": "role", "fields": [],
         "label": "Account collection role", "label_ko": "계정 수집 역할"},
    ],
    "features": [
        {"id": "inventory", "label": "Collect IAM credential records", "label_ko": "IAM 자격증명 목록 가져오기", "options": [
            {"name": "creator", "required": True, "label": "Look up key creators and STS session issuance in CloudTrail", "label_ko": "CloudTrail에서 키 생성자·STS 임시 세션 발급 기록 조회", "default": True}],
         "permissions": [*_BASE, *_permissions(
             "iam:ListUsers iam:ListAccessKeys iam:GetAccessKeyLastUsed iam:ListUserTags "
             "iam:GenerateCredentialReport iam:GetCredentialReport iam:ListServiceSpecificCredentials"),
             *_permissions("cloudtrail:LookupEvents", option="creator"),
             # 기존 S3 trail 찾기(권한 확인이 로그 출처를 미리 채운다) — 없어도 Event History로 돈다
             *_permissions("cloudtrail:DescribeTrails", option="creator", conditional=True)]},
        {"id": "exposure", "include_if_supported": ["inventory"], "label": "Find exposed credentials in S3 objects and EC2 servers", "label_ko": "S3 객체·EC2 서버에서 노출된 키·토큰 찾기",
         # 어디를 검사할지 하나 이상: S3 버킷 객체(기본 켬, 끄면 고객 버킷 읽기를 묻지 않는다 — 계정 역할 스택의
         # EnableS3Scan=false)와 EC2 서버 안 파일(기본 끔 — 서버에서 고정 읽기 문서를 실행한다, EnableServerScan)
         # 콘솔은 이 둘을 기능 카드처럼 따로 보인다(이름이 카드 제목, 괄호 안은 풍선 설명)
         "options": [{"name": "s3_scan", "label": "Find exposed keys and tokens in S3 buckets",
                      "label_ko": "S3 버킷에서 노출된 키·토큰 찾기", "default": True},
                     {"name": "server_scan", "label": "Find exposed keys and tokens in EC2 servers (runs CreMore's read-only command through Systems Manager)",
                      "label_ko": "EC2 서버에서 노출된 키·토큰 찾기(Systems Manager로 CreMore 읽기 전용 명령 실행)", "default": False}],
         "at_least_one": ["s3_scan", "server_scan"],
         "permissions": [*_BASE, *_permissions(
            "s3:ListAllMyBuckets s3:GetBucketLocation s3:ListBucket s3:GetObject", option="s3_scan"),
            *_permissions("kms:Decrypt", option="s3_scan", conditional=True),
            # 버킷 기본 암호화의 KMS 키 찾기(권한 확인이 계정 역할 스택 명령에 키를 싣는다) — 없어도 검사는 돈다
            *_permissions("s3:GetEncryptionConfiguration", option="s3_scan", conditional=True),
            # 서버 검사 역할(CreMoreServerScan): 스택이 만든 고정 문서만 보내고 그 출력만 읽고 지운다
            *_permissions("ssm:SendCommand ssm:DescribeDocument ssm:GetDocument ssm:ListCommandInvocations "
                          "ssm:DescribeInstanceInformation ec2:DescribeInstances s3:ListBucketVersions s3:GetObjectVersion "
                          "s3:DeleteObjectVersion s3:GetBucketTagging s3:GetBucketVersioning s3:GetBucketPolicy", option="server_scan")]},
    ],
    "key_owner": ["owner_tag", "creator_audit", "name"],
}]
