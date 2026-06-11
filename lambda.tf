# =============================================================================
# Automated and Event-Driven Forensic Monitoring Framework
# Analysis & Feature Extraction Lambda — lambda.tf
# Target: AWS (us-east-1) — depends on baseline resources in main.tf
# =============================================================================
#
# This file packages and deploys the analysis_feature_extraction.py handler as
# the "ForensicAnalysisFeatureExtractor" Lambda function, wiring it to the
# DynamoDB state table, the two S3 buckets, and the SNS alert topic that are
# already declared in main.tf. All cross-resource references are dynamic so the
# function always receives the live, account/region-resolved names and ARNs.
# =============================================================================

# -----------------------------------------------------------------------------
# NOTE: the hashicorp/archive provider (used by the data "archive_file" below)
# is declared in main.tf's required_providers block — Terraform allows only one
# required_providers configuration per module.
# -----------------------------------------------------------------------------
# The forensic-evidence bucket policy only permits SSE-KMS writes whose resolved
# KMS key ARN equals the account's AWS-managed aws/s3 key. S3 always reports the
# *key* ARN (not the alias ARN) in s3:x-amz-server-side-encryption-aws-kms-key-id,
# so we resolve the real key ARN here and reuse it for both KMS_KEY_ID and that
# bucket policy condition (see main.tf). The aws/s3 key already exists in this
# account, so the lookup is safe. (The aws/sns key is intentionally NOT resolved
# via a data source — it is created lazily with the topic — so the role's KMS
# grant is scoped by a kms:ViaService condition instead.)
# -----------------------------------------------------------------------------
data "aws_kms_alias" "s3" {
  name = "alias/aws/s3"
}

# =============================================================================
# 1. Package the handler into dist/analysis_feature_extraction.zip
# =============================================================================

data "archive_file" "feature_extractor" {
  type        = "zip"
  source_file = "${path.module}/analysis_feature_extraction.py"
  output_path = "${path.module}/dist/analysis_feature_extraction.zip"
}

# =============================================================================
# 2. IAM Execution Role + Least-Privilege Custom Policy
# =============================================================================

data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    sid     = "LambdaServiceAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "feature_extractor" {
  name                  = "forensic-analysis-lambda-role"
  description           = "Execution role for the ForensicAnalysisFeatureExtractor Lambda"
  assume_role_policy    = data.aws_iam_policy_document.lambda_assume_role.json
  force_detach_policies = true

  tags = {
    Name    = "forensic-analysis-lambda-role"
    Purpose = "Least-privilege execution role for forensic analysis Lambda"
  }
}

# Least-privilege permission set scoped to exactly the resources this function
# touches. Every Resource ARN is pinned to a specific table / bucket / topic /
# log group — no wildcards on the resource dimension except object-level keys.
data "aws_iam_policy_document" "feature_extractor" {

  # --- CloudWatch Logs: write only to this function's own log group ---------
  statement {
    sid    = "CloudWatchLogsWrite"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      "${aws_cloudwatch_log_group.feature_extractor.arn}:*",
    ]
  }

  # --- DynamoDB: read/write items in ForensicStateTable only ----------------
  statement {
    sid    = "ForensicStateTableReadWrite"
    effect = "Allow"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
      "dynamodb:Query",
    ]
    resources = [
      aws_dynamodb_table.forensic_state.arn,
      "${aws_dynamodb_table.forensic_state.arn}/index/*",
    ]
  }

  # --- S3 evidence bucket: put sealed objects + their tags ------------------
  statement {
    sid    = "EvidenceBucketPutObject"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:PutObjectTagging",
    ]
    resources = [
      "${aws_s3_bucket.forensic_evidence.arn}/*",
    ]
  }

  # --- S3 raw log archive bucket: put transient raw log objects -------------
  statement {
    sid    = "LogArchiveBucketPutObject"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:PutObjectTagging",
    ]
    resources = [
      "${aws_s3_bucket.forensic_log_archive.arn}/*",
    ]
  }

  # --- SNS: publish anomaly alerts to the forensic-alerts topic only --------
  statement {
    sid       = "ForensicAlertsPublish"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.forensic_alerts.arn]
  }

  # --- KMS: only the keys required to (a) SSE-KMS the evidence object and
  #          (b) publish to the KMS-encrypted SNS topic. Restricted to the
  #          calling service via kms:ViaService so the role cannot use these
  #          keys for anything else. -----------------------------------------
  statement {
    sid    = "KmsForEvidenceAndAlerts"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey",
      "kms:Decrypt",
    ]
    # The AWS-managed aws/s3 and aws/sns keys can only be used via the S3 and
    # SNS services in this region on this principal's behalf; the kms:ViaService
    # condition is what enforces least privilege, not a key-ARN resource pin.
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values = [
        "s3.${local.region}.amazonaws.com",
        "sns.${local.region}.amazonaws.com",
      ]
    }
  }
}

resource "aws_iam_policy" "feature_extractor" {
  name        = "forensic-analysis-lambda-policy"
  description = "Least-privilege permissions for ForensicAnalysisFeatureExtractor"
  policy      = data.aws_iam_policy_document.feature_extractor.json
}

resource "aws_iam_role_policy_attachment" "feature_extractor" {
  role       = aws_iam_role.feature_extractor.name
  policy_arn = aws_iam_policy.feature_extractor.arn
}

# =============================================================================
# 3. CloudWatch Log Group (explicit, with retention — avoids the implicitly
#    created group with infinite retention; keeps us free-tier friendly)
# =============================================================================

resource "aws_cloudwatch_log_group" "feature_extractor" {
  name              = "/aws/lambda/ForensicAnalysisFeatureExtractor"
  retention_in_days = 14

  tags = {
    Name    = "ForensicAnalysisFeatureExtractor-logs"
    Purpose = "Execution logs for the forensic analysis Lambda"
  }
}

# =============================================================================
# 4. Lambda Function
# =============================================================================

resource "aws_lambda_function" "feature_extractor" {
  function_name = "ForensicAnalysisFeatureExtractor"
  description   = "Decodes CloudWatch Logs, screens for anomalies, and seals forensic evidence"

  role    = aws_iam_role.feature_extractor.arn
  runtime = "python3.11"
  handler = "analysis_feature_extraction.lambda_handler"

  filename         = data.archive_file.feature_extractor.output_path
  source_code_hash = data.archive_file.feature_extractor.output_base64sha256

  memory_size = 128
  timeout     = 30

  environment {
    variables = {
      FORENSIC_STATE_TABLE       = aws_dynamodb_table.forensic_state.name
      FORENSIC_EVIDENCE_BUCKET   = aws_s3_bucket.forensic_evidence.bucket
      FORENSIC_LOG_ARCHIVE_BUCKET = aws_s3_bucket.forensic_log_archive.bucket
      ANOMALY_TOPIC_ARN          = aws_sns_topic.forensic_alerts.arn
      ENABLE_RAW_LOG_DUAL_WRITE  = "true"

      # Required by the handler (os.environ["KMS_KEY_ID"]) for the SSE-KMS write
      # to forensic-evidence. Set to the resolved aws/s3 KEY ARN so the write
      # satisfies the evidence bucket's DenyNonAWSManagedKMSKey policy (which S3
      # evaluates against the key ARN, not the alias ARN).
      KMS_KEY_ID = data.aws_kms_alias.s3.target_key_arn
    }
  }

  depends_on = [
    aws_iam_role_policy_attachment.feature_extractor,
    aws_cloudwatch_log_group.feature_extractor,
  ]

  tags = {
    Name    = "ForensicAnalysisFeatureExtractor"
    # Lambda tag values disallow '&'; keep to the allowed character set.
    Purpose = "Analysis and feature extraction - anomaly screening"
  }
}

# =============================================================================
# 5. Resource-based permission: allow CloudWatch Logs to invoke the function
#    (used by a Logs subscription filter to push log batches to this Lambda).
# =============================================================================

resource "aws_lambda_permission" "allow_cloudwatch_logs" {
  statement_id  = "AllowInvocationFromCloudWatchLogs"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.feature_extractor.function_name
  principal     = "logs.${local.region}.amazonaws.com"
  source_account = local.account_id
}

# =============================================================================
# Outputs
# =============================================================================

output "feature_extractor_function_name" {
  description = "Name of the deployed forensic analysis Lambda function"
  value       = aws_lambda_function.feature_extractor.function_name
}

output "feature_extractor_function_arn" {
  description = "ARN of the deployed forensic analysis Lambda function"
  value       = aws_lambda_function.feature_extractor.arn
}

output "feature_extractor_role_arn" {
  description = "ARN of the Lambda execution role"
  value       = aws_iam_role.feature_extractor.arn
}
