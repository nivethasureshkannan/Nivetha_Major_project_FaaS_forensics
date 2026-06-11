#!/usr/bin/env python3
"""trigger_test.py — live end-to-end smoke test for the forensic pipeline.

Invokes PaymentProcessorDemo:
  * 5x in "normal" mode  -> trains the Welford online baseline in ForensicStateTable
  * 1x in "exploit" mode -> a CPU/memory spike that should be flagged as an anomaly
                            by ForensicAnalysisFeatureExtractor (evidence -> S3, alert -> SNS)

Invocations are sequential (RequestResponse) so the demo reuses one warm container /
log stream and the platform REPORT lines stay in timestamp order through the
CloudWatch Logs subscription filter.
"""
import base64
import json
import time

import boto3

REGION = "us-east-1"
TARGET_FUNCTION = "PaymentProcessorDemo"
NORMAL_RUNS = 5
GAP_BETWEEN_NORMALS = 2.0    # seconds — keep the same warm container/log stream
GAP_BEFORE_EXPLOIT = 30.0    # let the 5 baseline REPORTs flush + reach sample_count=5

lambda_client = boto3.client("lambda", region_name=REGION)


def invoke(mode: str, label: str) -> None:
    payload = json.dumps({"mode": mode}).encode("utf-8")
    resp = lambda_client.invoke(
        FunctionName=TARGET_FUNCTION,
        InvocationType="RequestResponse",
        LogType="Tail",
        Payload=payload,
    )
    status = resp["StatusCode"]
    body = resp["Payload"].read().decode("utf-8")

    # Decode the tail log (base64) and surface the platform REPORT line so the
    # Duration / Max Memory Used spike is visible right here in the terminal.
    report_line = ""
    if "LogResult" in resp:
        tail = base64.b64decode(resp["LogResult"]).decode("utf-8", "replace")
        for ln in tail.splitlines():
            if ln.startswith("REPORT RequestId:"):
                report_line = ln.strip()

    print(f"[{label}] mode={mode} StatusCode={status} response={body}")
    if report_line:
        print(f"        {report_line}")


def main() -> None:
    print("=== Phase 1: 5 NORMAL invocations (training the Welford baseline) ===")
    for i in range(1, NORMAL_RUNS + 1):
        invoke("normal", f"normal {i}/{NORMAL_RUNS}")
        if i < NORMAL_RUNS:
            time.sleep(GAP_BETWEEN_NORMALS)

    print(
        f"\n--- Waiting {GAP_BEFORE_EXPLOIT:.0f}s for the baseline REPORT lines to "
        f"flush through the subscription filter (sample_count -> 5) ---"
    )
    time.sleep(GAP_BEFORE_EXPLOIT)

    print("\n=== Phase 2: 1 EXPLOIT invocation (should be flagged as an anomaly) ===")
    invoke("exploit", "EXPLOIT 1/1")

    print(
        "\nDone. Allow ~60-90s for the exploit REPORT line to reach "
        "ForensicAnalysisFeatureExtractor, then inspect its CloudWatch logs."
    )


if __name__ == "__main__":
    main()
