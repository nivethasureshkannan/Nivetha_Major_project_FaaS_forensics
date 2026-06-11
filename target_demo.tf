# =============================================================================
# Automated and Event-Driven Forensic Monitoring Framework
# Demo Target Workload + Log Ingestion Bridge — target_demo.tf
# =============================================================================
#
# Stands up a throwaway "PaymentProcessorDemo" Lambda that mimics a production
# workload, then bridges its CloudWatch Logs to the live forensic analysis
# function via a subscription filter. The filter streams ONLY the platform
# "REPORT RequestId:" performance-metric lines into ForensicAnalysisFeatureExtractor.
#
#   PaymentProcessorDemo  →  /aws/lambda/PaymentProcessorDemo (Log Group)
#                         →  subscription filter ("REPORT RequestId:")
#                         →  ForensicAnalysisFeatureExtractor (Lambda destination)
# =============================================================================

# -----------------------------------------------------------------------------
# 1. Package the demo handler (inline source — no separate .py file needed)
# -----------------------------------------------------------------------------
data "archive_file" "payment_processor_demo" {
  type        = "zip"
  output_path = "${path.module}/dist/payment_processor_demo.zip"

  source {
    filename = "payment_processor_demo.py"
    content  = <<-PY
      """PaymentProcessorDemo — synthetic production workload for forensic testing."""
      import json
      import random
      import time


      def lambda_handler(event, context):
          # The payload "mode" controls behaviour so the same function can emit
          # both a stable baseline (normal) and an anomalous REPORT line (exploit).
          mode = (event or {}).get("mode", "normal")
          txn_id = f"txn-{random.randint(100000, 999999)}"

          if mode == "exploit":
              # Simulate a compromised/abnormal execution: a sustained CPU burn
              # plus a bounded ~40 MB memory balloon, so the platform REPORT line
              # shows a large Duration and elevated Max Memory Used vs baseline.
              print(f"PaymentProcessorDemo: SUSPICIOUS payment {txn_id} (mode=exploit)")
              balloon = bytearray(40 * 1024 * 1024)  # ~40 MB, safely under 128 MB
              deadline = time.time() + 3.0
              acc = 0
              while time.time() < deadline:
                  acc += sum(i * i for i in range(2000))
              print(f"PaymentProcessorDemo: payment {txn_id} done (acc={acc}, mem={len(balloon)})")
          else:
              print(f"PaymentProcessorDemo: processing payment {txn_id}")
              time.sleep(random.uniform(0.01, 0.05))
              print(f"PaymentProcessorDemo: payment {txn_id} completed")

          return {"statusCode": 200, "body": json.dumps({"txn_id": txn_id, "mode": mode, "status": "processed"})}
    PY
  }
}

# -----------------------------------------------------------------------------
# 2. Execution role for the demo function (basic CloudWatch Logs write only)
# -----------------------------------------------------------------------------
resource "aws_iam_role" "payment_processor_demo" {
  name               = "payment-processor-demo-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json # reused from lambda.tf

  tags = {
    Name    = "payment-processor-demo-role"
    Purpose = "Execution role for the demo payment workload"
  }
}

# AWS-managed basic execution policy: create log stream + put log events.
resource "aws_iam_role_policy_attachment" "payment_processor_demo_basic" {
  role       = aws_iam_role.payment_processor_demo.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# -----------------------------------------------------------------------------
# 3. Explicit log group for the demo function (so the subscription filter has a
#    concrete dependency and the group exists with a sane retention period).
# -----------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "payment_processor_demo" {
  name              = "/aws/lambda/PaymentProcessorDemo"
  retention_in_days = 3

  tags = {
    Name    = "PaymentProcessorDemo-logs"
    Purpose = "Demo workload logs - source of forensic REPORT metrics"
  }
}

# -----------------------------------------------------------------------------
# 4. The demo "production" Lambda function
# -----------------------------------------------------------------------------
resource "aws_lambda_function" "payment_processor_demo" {
  function_name = "PaymentProcessorDemo"
  description   = "Synthetic production workload that emits CloudWatch REPORT metrics"

  role    = aws_iam_role.payment_processor_demo.arn
  runtime = "python3.11"
  handler = "payment_processor_demo.lambda_handler"

  filename         = data.archive_file.payment_processor_demo.output_path
  source_code_hash = data.archive_file.payment_processor_demo.output_base64sha256

  memory_size = 128
  timeout     = 10

  depends_on = [
    aws_iam_role_policy_attachment.payment_processor_demo_basic,
    aws_cloudwatch_log_group.payment_processor_demo,
  ]

  tags = {
    Name    = "PaymentProcessorDemo"
    Purpose = "Demo target workload for forensic ingestion"
  }
}

# -----------------------------------------------------------------------------
# 5. Log ingestion bridge: stream REPORT lines → ForensicAnalysisFeatureExtractor
# -----------------------------------------------------------------------------
resource "aws_cloudwatch_log_subscription_filter" "forensic_report_stream" {
  name            = "forensic_report_stream"
  log_group_name  = aws_cloudwatch_log_group.payment_processor_demo.name
  destination_arn = aws_lambda_function.feature_extractor.arn # the live analysis function

  # Exact-phrase match: the embedded double quotes make CloudWatch match the
  # literal substring "REPORT RequestId:" rather than treating the space as a
  # separator between two independent terms. Only platform REPORT lines stream.
  filter_pattern = "\"REPORT RequestId:\""

  # The resource-based permission allowing logs.<region>.amazonaws.com to invoke
  # the destination function lives in lambda.tf; it must exist before CloudWatch
  # Logs will accept this subscription.
  depends_on = [aws_lambda_permission.allow_cloudwatch_logs]
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------
output "demo_function_name" {
  description = "Name of the demo target workload function"
  value       = aws_lambda_function.payment_processor_demo.function_name
}

output "demo_log_group_name" {
  description = "Log group streamed into the forensic analysis function"
  value       = aws_cloudwatch_log_group.payment_processor_demo.name
}

output "subscription_filter_name" {
  description = "Name of the forensic log ingestion subscription filter"
  value       = aws_cloudwatch_log_subscription_filter.forensic_report_stream.name
}
