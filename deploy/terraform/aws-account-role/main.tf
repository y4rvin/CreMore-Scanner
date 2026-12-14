# CreMore collection role for one AWS account: the same role, trust and inline policies as the CloudFormation
# template deploy/cloudformation/member-account-role.yaml (tests compare them). Account values are variables.
terraform {
  required_version = ">= 1.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

data "aws_partition" "current" {}

data "aws_caller_identity" "current" {}

locals {
  partition  = data.aws_partition.current.partition
  account_id = data.aws_caller_identity.current.account_id
  url_suffix = data.aws_partition.current.dns_suffix

  has_collector          = var.collector_base_role_arn != ""
  trusts_identity_center = !local.has_collector && var.trusted_principal_type == "IdentityCenter"
  investigation_enabled  = var.enable_inventory || var.enable_exposure
  creator_lookup_enabled = var.enable_inventory && var.enable_creator_lookup
  trail_enabled          = local.creator_lookup_enabled && var.trail_bucket != ""
  trail_kms_enabled      = local.trail_enabled && var.trail_kms_key_arn != ""
  s3_scan_enabled        = var.enable_exposure && var.enable_s3_scan
  kms_enabled            = local.s3_scan_enabled && var.enable_kms_decrypt
  server_scan_enabled    = var.enable_exposure && var.enable_server_scan

  trust_identity_center = {
    Effect    = "Allow"
    Principal = { AWS = "arn:${local.partition}:iam::${var.identity_center_account_id}:root" }
    Action    = "sts:AssumeRole"
    Condition = {
      StringEquals = { "sts:ExternalId" = var.external_id }
      ArnLike      = { "aws:PrincipalArn" = var.trusted_principal_pattern }
    }
  }
  trust_principal = {
    Effect    = "Allow"
    Principal = { AWS = local.has_collector ? var.collector_base_role_arn : var.trusted_principal_arn }
    Action    = "sts:AssumeRole"
    Condition = { StringEquals = { "sts:ExternalId" = var.external_id } }
  }
  trust_collector_session = {
    Effect    = "Allow"
    Principal = { AWS = var.collector_base_role_arn }
    Action    = ["sts:SetSourceIdentity", "sts:TagSession"]
  }

  statement_session_check = {
    Sid    = "SessionCheck"
    Effect = "Allow"
    Action = [
      "sts:GetCallerIdentity",
      "ec2:DescribeRegions",
    ]
    Resource = "*"
  }
  statement_bucket_discovery = {
    Sid    = "BucketDiscovery"
    Effect = "Allow"
    Action = [
      "s3:ListAllMyBuckets",
      "s3:GetBucketLocation",
    ]
    Resource = "*"
  }
  statement_object_discovery_and_read = {
    Sid    = "ObjectDiscoveryAndRead"
    Effect = "Allow"
    Action = [
      "s3:ListBucket",
      "s3:ListBucketVersions",
      "s3:GetBucketVersioning",
      "s3:GetBucketTagging",
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketPolicy",
      "s3:GetBucketAcl",
      "s3:GetInventoryConfiguration",
      "s3:GetEncryptionConfiguration",
    ]
    Resource = "arn:${local.partition}:s3:::*"
  }
  statement_object_read = {
    Sid    = "ObjectRead"
    Effect = "Allow"
    Action = [
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:GetObjectTagging",
      "s3:GetObjectAcl",
    ]
    Resource = "arn:${local.partition}:s3:::*/*"
  }
  statement_iam_enrichment = {
    Sid    = "IAMEnrichment"
    Effect = "Allow"
    Action = [
      "iam:GetAccessKeyLastUsed",
      "iam:ListAccessKeys",
      "iam:GetUser",
      "iam:ListUserTags",
      "iam:ListServiceSpecificCredentials",
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "iam:ListUsers",
      "iam:ListSSHPublicKeys",
      "iam:GetSSHPublicKey",
      "iam:ListSigningCertificates",
      "iam:SimulatePrincipalPolicy",
      "iam:ListUserPolicies",
      "iam:GetUserPolicy",
      "iam:ListAttachedUserPolicies",
      "iam:ListGroupsForUser",
      "iam:ListGroupPolicies",
      "iam:GetGroupPolicy",
      "iam:ListAttachedGroupPolicies",
      "iam:GetRole",
      "iam:ListRolePolicies",
      "iam:GetRolePolicy",
      "iam:ListAttachedRolePolicies",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ]
    Resource = "*"
  }
  statement_list_account_trail = {
    Sid      = "ListAccountTrail"
    Effect   = "Allow"
    Action   = "s3:ListBucket"
    Resource = "arn:${local.partition}:s3:::${var.trail_bucket}"
    Condition = {
      StringLike = {
        "s3:prefix" = "${var.trail_prefix}/${local.account_id}/CloudTrail/*"
      }
    }
  }
  statement_read_account_trail_files = {
    Sid      = "ReadAccountTrailFiles"
    Effect   = "Allow"
    Action   = "s3:GetObject"
    Resource = "arn:${local.partition}:s3:::${var.trail_bucket}/${var.trail_prefix}/${local.account_id}/CloudTrail/*"
  }
  statement_decrypt_account_trail_files = {
    Sid      = "DecryptAccountTrailFiles"
    Effect   = "Allow"
    Action   = "kms:Decrypt"
    Resource = var.trail_kms_key_arn
    Condition = {
      StringLike = {
        "kms:ViaService" = "s3.*.${local.url_suffix}"
      }
    }
  }
  statement_observed_credential_usage = {
    Sid    = "ObservedCredentialUsage"
    Effect = "Allow"
    Action = [
      "cloudtrail:LookupEvents",
      "cloudtrail:DescribeTrails",
    ]
    Resource = "*"
  }
  statement_secrets_manager_metadata = {
    Sid    = "SecretsManagerMetadata"
    Effect = "Allow"
    Action = [
      "secretsmanager:DescribeSecret",
      "secretsmanager:ListSecretVersionIds",
      "secretsmanager:GetResourcePolicy",
    ]
    Resource = "*"
  }
  statement_kms_key_policy_read = {
    Sid    = "KmsKeyPolicyRead"
    Effect = "Allow"
    Action = [
      "kms:GetKeyPolicy",
    ]
    Resource = "arn:${local.partition}:kms:*:${local.account_id}:key/*"
  }
  statement_credential_linkage_metadata = {
    Sid    = "CredentialLinkageMetadata"
    Effect = "Allow"
    Action = [
      "iam:ListServerCertificates",
      "iam:GetServerCertificate",
      "sts:GetAccessKeyInfo",
      "rolesanywhere:ListTrustAnchors",
      "rolesanywhere:ListProfiles",
      "rolesanywhere:ListCrls",
      "rolesanywhere:ListSubjects",
      "rolesanywhere:GetSubject",
      "ec2:DescribeKeyPairs",
      "cloudfront:ListPublicKeys",
      "iot:ListCertificates",
      "iot:DescribeCertificate",
      "acm:ListCertificates",
      "acm:GetCertificate",
      "cognito-idp:ListUserPools",
      "cognito-idp:ListUserPoolClients",
    ]
    Resource = "*"
  }
}

resource "aws_iam_role" "scanner_role" {
  name                 = var.member_scanner_role_name
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      local.trusts_identity_center ? [local.trust_identity_center] : [],
      local.trusts_identity_center ? [] : [local.trust_principal],
      local.has_collector ? [local.trust_collector_session] : [],
    )
  })

  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == var.target_account_id
      error_message = "Sign in to the target AWS account before applying this role."
    }
    precondition {
      condition     = local.has_collector || var.trusted_principal_type != "CentralRole"
      error_message = "CentralRole trust requires collector_base_role_arn."
    }
    precondition {
      condition     = local.has_collector || (var.trusted_principal_type != "IamRole" && var.trusted_principal_type != "IamUser") || var.trusted_principal_arn != ""
      error_message = "IamRole and IamUser trust require trusted_principal_arn."
    }
    precondition {
      condition     = local.has_collector || var.trusted_principal_type != "IdentityCenter" || (var.identity_center_account_id != "" && var.trusted_principal_pattern != "")
      error_message = "IdentityCenter trust requires identity_center_account_id and trusted_principal_pattern."
    }
    precondition {
      condition     = var.enable_inventory || var.enable_exposure
      error_message = "Turn on enable_inventory, enable_exposure or both."
    }
    precondition {
      condition     = !var.enable_server_scan || var.enable_exposure
      error_message = "enable_server_scan is part of exposure scanning and requires enable_exposure."
    }
    precondition {
      condition     = !var.enable_exposure || var.enable_s3_scan || var.enable_server_scan
      error_message = "Exposure scanning needs enable_s3_scan, enable_server_scan or both."
    }
  }
}

resource "aws_iam_role_policy" "scanner_role_scanner_mutation_deny" {
  name = "ScannerMutationDeny"
  role = aws_iam_role.scanner_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyScannerSourceMutation"
        Effect = "Deny"
        Action = [
          "s3:Put*",
          "s3:Delete*",
          "s3:Create*",
          "s3:Update*",
          "s3:Replicate*",
          "s3:RestoreObject",
          "s3:AbortMultipartUpload",
          "s3:BypassGovernanceRetention",
          "s3:InitiateReplication",
          "s3:PauseReplication",
          "s3:Write*",
          "iam:Add*",
          "iam:Attach*",
          "iam:Change*",
          "iam:Create*",
          "iam:Deactivate*",
          "iam:Delete*",
          "iam:Detach*",
          "iam:Enable*",
          "iam:PassRole",
          "iam:Put*",
          "iam:Remove*",
          "iam:Reset*",
          "iam:Resync*",
          "iam:Set*",
          "iam:Tag*",
          "iam:Untag*",
          "iam:Update*",
          "iam:Upload*",
          "secretsmanager:Create*",
          "secretsmanager:Delete*",
          "secretsmanager:Put*",
          "secretsmanager:Update*",
          "secretsmanager:Rotate*",
          "secretsmanager:Restore*",
          "secretsmanager:Replicate*",
          "secretsmanager:Remove*",
          "secretsmanager:Stop*",
          "secretsmanager:CancelRotateSecret",
          "secretsmanager:Tag*",
          "secretsmanager:Untag*",
          "secretsmanager:GetSecretValue",
          "secretsmanager:BatchGetSecretValue",
          "cloudtrail:Create*",
          "cloudtrail:Update*",
          "cloudtrail:Delete*",
          "cloudtrail:Put*",
          "cloudtrail:StartLogging",
          "cloudtrail:StopLogging",
          "cloudtrail:AddTags",
          "cloudtrail:RemoveTags",
          "cloudtrail:RestoreEventDataStore",
          "cloudtrail:EnableFederation",
          "cloudtrail:DisableFederation",
          "cloudtrail:StartEventDataStoreIngestion",
          "cloudtrail:StopEventDataStoreIngestion",
          "cloudtrail:StartImport",
          "cloudtrail:StopImport",
          "cloudtrail:RegisterOrganizationDelegatedAdmin",
          "cloudtrail:DeregisterOrganizationDelegatedAdmin",
          "events:Put*",
          "events:Create*",
          "events:Update*",
          "events:Delete*",
          "events:Remove*",
          "events:EnableRule",
          "events:DisableRule",
          "sqs:CreateQueue",
          "sqs:DeleteQueue",
          "sqs:PurgeQueue",
          "sqs:SetQueueAttributes",
          "sqs:AddPermission",
          "sqs:RemovePermission",
          "kms:Create*",
          "kms:Delete*",
          "kms:Disable*",
          "kms:Enable*",
          "kms:Put*",
          "kms:Update*",
          "kms:Schedule*",
          "kms:CancelKeyDeletion",
          "kms:Tag*",
          "kms:Untag*",
          "kms:RevokeGrant",
          "kms:RetireGrant",
          "kms:ImportKeyMaterial",
          "kms:ReplicateKey",
        ]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_role_policy" "scanner_role_collection_access" {
  name = "CollectionAccess"
  role = aws_iam_role.scanner_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [local.statement_session_check],
      local.s3_scan_enabled ? [local.statement_bucket_discovery] : [],
      local.s3_scan_enabled ? [local.statement_object_discovery_and_read] : [],
      local.s3_scan_enabled ? [local.statement_object_read] : [],
      var.enable_inventory ? [local.statement_iam_enrichment] : [],
      local.trail_enabled ? [local.statement_list_account_trail] : [],
      local.trail_enabled ? [local.statement_read_account_trail_files] : [],
      local.trail_kms_enabled ? [local.statement_decrypt_account_trail_files] : [],
      local.creator_lookup_enabled ? [local.statement_observed_credential_usage] : [],
      local.investigation_enabled ? [local.statement_secrets_manager_metadata] : [],
      local.investigation_enabled ? [local.statement_kms_key_policy_read] : [],
      var.enable_inventory ? [local.statement_credential_linkage_metadata] : [],
    )
  })
}

resource "aws_iam_role_policy" "scanner_role_explicit_kms_decrypt" {
  count = local.kms_enabled ? 1 : 0
  name  = "ExplicitKmsDecrypt"
  role  = aws_iam_role.scanner_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = var.kms_key_arns
      },
    ]
  })
}

resource "aws_iam_role_policy" "scanner_role_assume_server_scan" {
  count = local.server_scan_enabled ? 1 : 0
  name  = "AssumeServerScan"
  role  = aws_iam_role.scanner_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "sts:AssumeRole",
          "sts:SetSourceIdentity",
          "sts:TagSession",
        ]
        Resource = "arn:${local.partition}:iam::${local.account_id}:role/CreMoreServerScan"
      },
      {
        Effect   = "Allow"
        Action   = "iam:SimulatePrincipalPolicy"
        Resource = "arn:${local.partition}:iam::${local.account_id}:role/CreMoreServerScan"
      },
    ]
  })
}
