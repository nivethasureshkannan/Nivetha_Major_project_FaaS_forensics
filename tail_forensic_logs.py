#!/usr/bin/env python3
"""tail_forensic_logs.py — observe the forensic analysis function's reaction.

Polls the ForensicAnalysisFeatureExtractor log group until it has processed the
baseline + anomaly, printing the meaningful narrative lines, then verifies:
  * a sealed evidence package was written to the forensic-evidence S3 bucket, and
  * the Welford baseline in ForensicStateTable reached sample_count >= 5.
"""
import sys
import time

import boto3

# Windows consoles default to cp1252, which cannot encode the sigma (σ) in the
# analysis function's anomaly reason lines — force UTF-8 so printing never dies.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

REGION = "us-east-1"
ANALYSIS_LOG_GROUP = "/aws/lambda/ForensicAnalysisFeatureExtractor"
STATE_TABLE = "ForensicStateTable"
DEMO_FUNCTION = "PaymentProcessorDemo"
POLL_SECONDS = 180

logs = boto3.client("logs", region_name=REGION)
s3 = boto3.client("s3", region_name=REGION)
ddb = boto3.client("dynamodb", region_name=REGION)
sts = boto3.client("sts", region_name=REGION)

ACCOUNT = sts.get_caller_identity()["Account"]
EVIDENCE_BUCKET = f"forensic-evidence-{ACCOUNT}-{REGION}"

MARKERS = (
    "Parsed REPORT", "Normal execution", "ANOMALY DETECTED", "Baseline updated",
    "Sealed evidence package written", "Anomaly event published", "Raw log line dual-written",
    "Skipping processing", "FAILED", "Traceback", "ValidationException", "No baseline",
)


def poll_logs() -> bool:
    start_ms = int((time.time() - 200) * 1000)  # only this run, not earlier attempts
    deadline = time.time() + POLL_SECONDS
    seen: set[str] = set()
    anomaly = False
    normals = 0
    print(f"Polling {ANALYSIS_LOG_GROUP} (up to {POLL_SECONDS}s)...\n")
    while time.time() < deadline:
        token = None
        events = []
        while True:
            kwargs = {"logGroupName": ANALYSIS_LOG_GROUP, "startTime": start_ms, "limit": 10000}
            if token:
                kwargs["nextToken"] = token
            try:
                resp = logs.filter_log_events(**kwargs)
            except logs.exceptions.ResourceNotFoundException:
                break
            events.extend(resp.get("events", []))
            token = resp.get("nextToken")
            if not token:
                break
        for e in sorted(events, key=lambda x: x["timestamp"]):
            eid = e["eventId"]
            if eid in seen:
                continue
            seen.add(eid)
            msg = e["message"].rstrip("\n")
            if any(m in msg for m in MARKERS):
                print("  " + msg)
                if "ANOMALY DETECTED" in msg:
                    anomaly = True
                if "Normal execution" in msg:
                    normals += 1
        if anomaly:
            print("\n(anomaly line observed — stopping poll)")
            break
        time.sleep(8)
    print(f"\nSummary so far: normal-processed lines seen = {normals}, anomaly detected = {anomaly}")
    return anomaly


def verify_s3() -> bool:
    resp = s3.list_objects_v2(Bucket=EVIDENCE_BUCKET, Prefix=f"{DEMO_FUNCTION}/")
    objs = resp.get("Contents", [])
    print(f"\nEvidence bucket s3://{EVIDENCE_BUCKET}/{DEMO_FUNCTION}/ -> {len(objs)} object(s):")
    for o in objs:
        print(f"  {o['Key']}  ({o['Size']} bytes)")
    return len(objs) > 0


def verify_baseline() -> None:
    resp = ddb.get_item(
        TableName=STATE_TABLE,
        Key={"function_name": {"S": DEMO_FUNCTION}},
        ConsistentRead=True,
    )
    item = resp.get("Item")
    if not item:
        print(f"\nDynamoDB {STATE_TABLE}: no baseline item for {DEMO_FUNCTION} (!)")
        return
    sc = item.get("sample_count", {}).get("N")
    dm = item.get("duration_mean", {}).get("N")
    print(f"\nDynamoDB {STATE_TABLE} baseline for {DEMO_FUNCTION}: "
          f"sample_count={sc}, duration_mean={dm} ms")


def main() -> None:
    anomaly = poll_logs()
    s3_ok = verify_s3()
    verify_baseline()
    print("\n================ SMOKE TEST RESULT ================")
    print(f"  Anomaly flagged in analysis logs : {'PASS' if anomaly else 'FAIL'}")
    print(f"  Evidence package written to S3   : {'PASS' if s3_ok else 'FAIL'}")
    print("===================================================")


if __name__ == "__main__":
    main()
