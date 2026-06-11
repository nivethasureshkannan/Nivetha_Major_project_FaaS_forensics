# =============================================================================
# Automated and Event-Driven Forensic Monitoring Framework
# Baseline Infrastructure — main.tf
# Target: AWS Free Tier (Single Account, us-east-1)
# =============================================================================

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

# =============================================================================
# 1. AWS Provider Configuration
# =============================================================================

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      Project     = "ForensicMonitoringFramework"
      Environment = "dev"
      ManagedBy   = "Terraform"
    }
  }
}

# =============================================================================
# Data Sources
# =============================================================================

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name

  alert_email = "24008.majorproject@gmail.com"
}

# =============================================================================
# 2. AWS Budget Alert
# =============================================================================

resource "aws_budgets_budget" "monthly_cost_alert" {
  name              = "forensic-framework-monthly-budget"
  budget_type       = "COST"
  limit_amount      = "1.00"
  limit_unit        = "USD"
  time_unit         = "MONTHLY"
  time_period_start = "2024-01-01_00:00"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [local.alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [local.alert_email]
  }
}

# =============================================================================
# 3a. Secure S3 Evidence Bucket
# =============================================================================

resource "aws_s3_bucket" "forensic_evidence" {
  bucket        = "forensic-evidence-${local.account_id}-${local.region}"
  force_destroy = false # Never allow accidental bucket deletion via Terraform

  # Object Lock must be enabled at bucket creation time
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "forensic_evidence" {
  bucket = aws_s3_bucket.forensic_evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "forensic_evidence" {
  bucket = aws_s3_bucket.forensic_evidence.id

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.forensic_evidence]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "forensic_evidence" {
  bucket = aws_s3_bucket.forensic_evidence.id

  rule {
    bucket_key_enabled = true # Reduces KMS API call volume significantly

    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
      # Uses AWS-managed key (aws/s3) — no custom KMS key costs
    }
  }
}

resource "aws_s3_bucket_public_access_block" "forensic_evidence" {
  bucket = aws_s3_bucket.forensic_evidence.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "forensic_evidence" {
  bucket = aws_s3_bucket.forensic_evidence.id

  policy = jsonencode({
    Version = "2012-10-17"
    Id      = "ForensicEvidenceBucketPolicy"
    Statement = [
      {
        # Deny any request not using TLS
        Sid       = "DenyNonTLSRequests"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.forensic_evidence.arn,
          "${aws_s3_bucket.forensic_evidence.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        # Deny uploads that do not specify server-side encryption
        Sid       = "DenyUnencryptedObjectUploads"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.forensic_evidence.arn}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption" = "aws:kms"
          }
        }
      },
      {
        # Deny uploads that attempt to use a non-AWS-managed KMS key
        Sid       = "DenyNonAWSManagedKMSKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.forensic_evidence.arn}/*"
        Condition = {
          StringNotEqualsIfExists = {
            # S3 reports the resolved KEY ARN (not the alias ARN) for this
            # condition key, so we must compare against the aws/s3 key ARN.
            "s3:x-amz-server-side-encryption-aws-kms-key-id" = data.aws_kms_alias.s3.target_key_arn
          }
        }
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.forensic_evidence]
}

# =============================================================================
# 3b. Raw Log Archive Bucket (short-lived, free-tier safe)
# =============================================================================

resource "aws_s3_bucket" "forensic_log_archive" {
  bucket        = "forensic-log-archive-${local.account_id}-${local.region}"
  force_destroy = true # Safe to destroy: logs are transient by design
}

resource "aws_s3_bucket_versioning" "forensic_log_archive" {
  bucket = aws_s3_bucket.forensic_log_archive.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "forensic_log_archive" {
  bucket = aws_s3_bucket.forensic_log_archive.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "forensic_log_archive" {
  bucket = aws_s3_bucket.forensic_log_archive.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "forensic_log_archive" {
  bucket = aws_s3_bucket.forensic_log_archive.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyNonTLSRequests"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.forensic_log_archive.arn,
          "${aws_s3_bucket.forensic_log_archive.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.forensic_log_archive]
}

# Lifecycle rule: permanently delete all objects after 3 days (free-tier guard)
resource "aws_s3_bucket_lifecycle_configuration" "forensic_log_archive" {
  bucket = aws_s3_bucket.forensic_log_archive.id

  rule {
    id     = "auto-delete-raw-logs"
    status = "Enabled"

    filter {
      prefix = "" # Applies to all objects in the bucket
    }

    expiration {
      days = 3
    }

    noncurrent_version_expiration {
      noncurrent_days = 1
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.forensic_log_archive]
}

# =============================================================================
# 4. Amazon DynamoDB Tables (Provisioned Mode — Free Tier: 25 RCU / 25 WCU)
# =============================================================================

resource "aws_dynamodb_table" "forensic_state" {
  name           = "ForensicStateTable"
  billing_mode   = "PROVISIONED"
  read_capacity  = 5
  write_capacity = 5
  # The analysis Lambda keys its Welford baseline by the monitored function's
  # name (analysis_feature_extraction.py get_item/put_item use "function_name"),
  # so the table's partition key must match that attribute exactly.
  hash_key = "function_name"

  attribute {
    name = "function_name"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = null # null = AWS-managed key (aws/dynamodb), no extra cost
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = {
    Name    = "ForensicStateTable"
    Purpose = "Tracks per-function forensic collection state"
  }
}

resource "aws_dynamodb_table" "forensic_evidence_ledger" {
  name           = "ForensicEvidenceLedger"
  billing_mode   = "PROVISIONED"
  read_capacity  = 5
  write_capacity = 5
  hash_key       = "EventID"

  attribute {
    name = "EventID"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = null # AWS-managed key (aws/dynamodb)
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = {
    Name    = "ForensicEvidenceLedger"
    Purpose = "Immutable ledger of all forensic evidence packages"
  }
}

resource "aws_dynamodb_table" "forensic_config" {
  name           = "ForensicConfigTable"
  billing_mode   = "PROVISIONED"
  read_capacity  = 5
  write_capacity = 5
  hash_key       = "ConfigKey"

  attribute {
    name = "ConfigKey"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = null # AWS-managed key (aws/dynamodb)
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = {
    Name    = "ForensicConfigTable"
    Purpose = "Framework configuration and thresholds"
  }
}

# =============================================================================
# 5. Amazon SNS — Forensic Alert Topic & Email Subscription
# =============================================================================

resource "aws_sns_topic" "forensic_alerts" {
  name              = "forensic-alerts"
  kms_master_key_id = "alias/aws/sns" # AWS-managed key for SNS encryption at rest

  tags = {
    Name    = "forensic-alerts"
    Purpose = "Delivers forensic anomaly and incident alerts"
  }
}

resource "aws_sns_topic_policy" "forensic_alerts" {
  arn = aws_sns_topic.forensic_alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowAccountPublish"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${local.account_id}:root"
        }
        Action   = "SNS:Publish"
        Resource = aws_sns_topic.forensic_alerts.arn
      },
      {
        # Allow EventBridge to publish alerts to this topic
        Sid    = "AllowEventBridgePublish"
        Effect = "Allow"
        Principal = {
          Service = "events.amazonaws.com"
        }
        Action   = "SNS:Publish"
        Resource = aws_sns_topic.forensic_alerts.arn
        Condition = {
          ArnLike = {
            "aws:SourceArn" = "arn:aws:events:${local.region}:${local.account_id}:rule/*"
          }
          StringEquals = {
            "aws:SourceAccount" = local.account_id
          }
        }
      },
      {
        # Deny any publish attempt not using TLS
        Sid       = "DenyNonTLSPublish"
        Effect    = "Deny"
        Principal = "*"
        Action    = "SNS:Publish"
        Resource  = aws_sns_topic.forensic_alerts.arn
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

resource "aws_sns_topic_subscription" "forensic_alerts_email" {
  topic_arn = aws_sns_topic.forensic_alerts.arn
  protocol  = "email"
  endpoint  = local.alert_email
}

# =============================================================================
# EventBridge Rule — Catch all forensic Lambda invocation events
# (Placeholder rule; Lambda targets will be added in subsequent chat sessions)
# =============================================================================

resource "aws_cloudwatch_event_rule" "forensic_lambda_events" {
  name        = "forensic-lambda-event-capture"
  description = "Captures Lambda function invocation and state-change events for forensic processing"

  event_pattern = jsonencode({
    source      = ["aws.lambda"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["lambda.amazonaws.com"]
      eventName   = ["Invoke", "UpdateFunctionCode", "UpdateFunctionConfiguration", "AddPermission", "RemoveLayerVersionPermission"]
    }
  })

  state = "ENABLED"

  tags = {
    Name    = "forensic-lambda-event-capture"
    Purpose = "Source rule for forensic event pipeline"
  }
}

resource "aws_cloudwatch_event_target" "forensic_alerts_sns" {
  rule      = aws_cloudwatch_event_rule.forensic_lambda_events.name
  target_id = "SendToForensicAlertsSNS"
  arn       = aws_sns_topic.forensic_alerts.arn
}

# =============================================================================
# Outputs — referenced by downstream Terraform sessions / Lambda code
# =============================================================================

output "evidence_bucket_name" {
  description = "Name of the secure S3 evidence bucket"
  value       = aws_s3_bucket.forensic_evidence.bucket
}

output "evidence_bucket_arn" {
  description = "ARN of the secure S3 evidence bucket"
  value       = aws_s3_bucket.forensic_evidence.arn
}

output "log_archive_bucket_name" {
  description = "Name of the transient raw log archive bucket"
  value       = aws_s3_bucket.forensic_log_archive.bucket
}

output "log_archive_bucket_arn" {
  description = "ARN of the transient raw log archive bucket"
  value       = aws_s3_bucket.forensic_log_archive.arn
}

output "dynamodb_state_table_name" {
  description = "DynamoDB ForensicStateTable name"
  value       = aws_dynamodb_table.forensic_state.name
}

output "dynamodb_evidence_ledger_table_name" {
  description = "DynamoDB ForensicEvidenceLedger name"
  value       = aws_dynamodb_table.forensic_evidence_ledger.name
}

output "dynamodb_config_table_name" {
  description = "DynamoDB ForensicConfigTable name"
  value       = aws_dynamodb_table.forensic_config.name
}

output "sns_forensic_alerts_arn" {
  description = "ARN of the forensic alerts SNS topic"
  value       = aws_sns_topic.forensic_alerts.arn
}

output "eventbridge_rule_name" {
  description = "Name of the EventBridge forensic capture rule"
  value       = aws_cloudwatch_event_rule.forensic_lambda_events.name
}
