variable "target_account_id" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^[0-9]{12}$", var.target_account_id))
    error_message = "target_account_id must be the 12-digit ID of the AWS account that gets the role."
  }
}

variable "external_id" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@:/_-]{16,128}$", var.external_id))
    error_message = "external_id must be the 16-128 character value from the CreMore connection."
  }
}

variable "member_scanner_role_name" {
  type    = string
  default = "CreMoreCollector"
  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", var.member_scanner_role_name))
    error_message = "member_scanner_role_name must be a valid IAM role name."
  }
}

variable "trusted_principal_type" {
  type    = string
  default = "CentralRole"
  validation {
    condition     = contains(["CentralRole", "IamRole", "IamUser", "IdentityCenter"], var.trusted_principal_type)
    error_message = "trusted_principal_type must be CentralRole, IamRole, IamUser or IdentityCenter."
  }
}

variable "trusted_principal_arn" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^$|^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]{1,512}$", var.trusted_principal_arn))
    error_message = "trusted_principal_arn must be an exact IAM role or user ARN."
  }
}

variable "identity_center_account_id" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^$|^[0-9]{12}$", var.identity_center_account_id))
    error_message = "identity_center_account_id must be a 12-digit AWS account ID."
  }
}

variable "trusted_principal_pattern" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^$|^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/aws-reserved/sso\\.amazonaws\\.com/([a-z]{2,4}(-[a-z]+)+-[0-9]/)?AWSReservedSSO_[A-Za-z0-9+=,.@_-]{1,32}_[?]{16}$", var.trusted_principal_pattern))
    error_message = "trusted_principal_pattern must match one Identity Center permission set role."
  }
}

variable "collector_base_role_arn" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^$|^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$", var.collector_base_role_arn))
    error_message = "collector_base_role_arn must be an IAM role ARN."
  }
}

variable "enable_inventory" {
  type    = bool
  default = false
}

variable "enable_exposure" {
  type    = bool
  default = false
}

variable "enable_creator_lookup" {
  type    = bool
  default = false
}

variable "enable_s3_scan" {
  type    = bool
  default = true
}

variable "enable_server_scan" {
  type    = bool
  default = false
}

variable "enable_kms_decrypt" {
  type    = bool
  default = false
}

variable "kms_key_arns" {
  type    = list(string)
  default = ["arn:aws:kms:us-east-1:000000000000:key/00000000-0000-0000-0000-000000000000"]
  validation {
    condition     = length(var.kms_key_arns) > 0 && alltrue([for value in var.kms_key_arns : length(value) > 0])
    error_message = "kms_key_arns must list explicit customer-managed key ARNs."
  }
}

variable "trail_bucket" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^$|^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.trail_bucket))
    error_message = "trail_bucket must be an S3 bucket name."
  }
}

variable "trail_prefix" {
  type    = string
  default = "AWSLogs"
  validation {
    condition     = can(regex("^([A-Za-z0-9_+=.@-]+/)*AWSLogs(/o-[a-z0-9]{10,32})?$", var.trail_prefix))
    error_message = "trail_prefix must end with AWSLogs or AWSLogs/<organization ID>."
  }
}

variable "trail_kms_key_arn" {
  type    = string
  default = ""
  validation {
    condition     = can(regex("^$|^arn:aws(-cn|-us-gov|-eusc)?:kms:[a-z0-9-]+:[0-9]{12}:key/([a-f0-9-]{36}|mrk-[a-f0-9]{32})$", var.trail_kms_key_arn))
    error_message = "trail_kms_key_arn must be a KMS key ARN."
  }
}
