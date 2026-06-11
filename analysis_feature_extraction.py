"""
analysis_feature_extraction.py
================================
Automated and Event-Driven Forensic Monitoring Framework
Component: Analysis & Feature Extraction Lambda Function

Responsibilities:
  1. Decode and decompress CloudWatch Logs Subscription Filter payloads (base64 + gzip).
  2. Parse Lambda REPORT lines and extract numeric performance metrics.
  3. Load per-function historical baseline from DynamoDB (ForensicStateTable).
  4. Compute Z-score / deviation-ratio anomaly screening (no external ML dependencies).
  5a. Normal path  → update rolling mean/variance baseline in DynamoDB; exit quietly.
  5b. Anomaly path → persist sealed JSON evidence package to 'forensic-evidence' (Object Lock
                     WORM), optionally dual-write the raw log line to 'forensic-log-archive'
                     (3-day expiry, free-tier scratch), then publish a high-priority SNS event.

Runtime: Python 3.11  |  AWS SDK: boto3 (bundled in Lambda runtime)
IAM: Least-privilege execution role assumed via environment.
Encryption: All S3 writes use SSE-KMS; DynamoDB table uses AWS-managed CMK.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import logging
import math
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# Environment variables (injected via Terraform / Lambda configuration)
# ---------------------------------------------------------------------------
DYNAMODB_TABLE_NAME: str = os.environ["FORENSIC_STATE_TABLE"]          # ForensicStateTable

# --- S3 bucket mapping (two distinct buckets with different retention policies) ---
# Long-term WORM store: Object Lock enabled, KMS-encrypted, indefinite retention.
# Receives the sealed JSON evidence package (metrics + hashes + baseline snapshot).
S3_EVIDENCE_BUCKET: str = os.environ["FORENSIC_EVIDENCE_BUCKET"]       # forensic-evidence

# Short-lived scratch store: 3-day lifecycle expiry, free-tier safe.
# Receives only the raw, unaltered REPORT log line for transient troubleshooting.
S3_LOG_ARCHIVE_BUCKET: str = os.environ["FORENSIC_LOG_ARCHIVE_BUCKET"] # forensic-log-archive

# Set to "true" to dual-write the raw log line to forensic-log-archive alongside
# the sealed package written to forensic-evidence.  Defaults to "true".
ENABLE_RAW_LOG_DUAL_WRITE: bool = (
    os.environ.get("ENABLE_RAW_LOG_DUAL_WRITE", "true").lower() == "true"
)

SNS_ANOMALY_TOPIC_ARN: str = os.environ["ANOMALY_TOPIC_ARN"]           # Fan-out SNS topic
KMS_KEY_ID: str = os.environ["KMS_KEY_ID"]                             # KMS CMK alias/ARN
ANOMALY_Z_SCORE_THRESHOLD: float = float(
    os.environ.get("ANOMALY_Z_SCORE_THRESHOLD", "3.0")                 # σ threshold (default 3)
)
ANOMALY_RATIO_THRESHOLD: float = float(
    os.environ.get("ANOMALY_RATIO_THRESHOLD", "2.0")                   # ratio fallback (default 2×)
)
MIN_BASELINE_SAMPLES: int = int(
    os.environ.get("MIN_BASELINE_SAMPLES", "5")                        # warm-up period
)

# ---------------------------------------------------------------------------
# AWS clients — initialised at cold-start for connection reuse
# ---------------------------------------------------------------------------
_dynamodb = boto3.resource("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1"))
_s3 = boto3.client("s3", region_name=os.environ.get("AWS_REGION", "us-east-1"))
_sns = boto3.client("sns", region_name=os.environ.get("AWS_REGION", "us-east-1"))

_state_table = _dynamodb.Table(DYNAMODB_TABLE_NAME)

# ---------------------------------------------------------------------------
# Regex: matches Lambda platform REPORT lines
# Example:
#   REPORT RequestId: abc123  Duration: 312.45 ms  Billed Duration: 313 ms
#   Memory Size: 128 MB  Max Memory Used: 87 MB  Init Duration: 210.12 ms
# ---------------------------------------------------------------------------
_REPORT_RE = re.compile(
    r"REPORT\s+RequestId:\s*(?P<request_id>\S+)"
    r".*?Duration:\s*(?P<duration>[0-9.]+)\s*ms"
    r".*?Billed\s+Duration:\s*(?P<billed_duration>[0-9]+)\s*ms"
    r".*?Memory\s+Size:\s*(?P<memory_size>[0-9]+)\s*MB"
    r".*?Max\s+Memory\s+Used:\s*(?P<max_memory_used>[0-9]+)\s*MB"
    r"(?:.*?Init\s+Duration:\s*(?P<init_duration>[0-9.]+)\s*ms)?",
    re.DOTALL,
)


# ---------------------------------------------------------------------------
# Data classes (stdlib only — no dataclasses import needed, plain dicts used)
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Step 1 — Decode & Decompress CloudWatch Logs payload
# ---------------------------------------------------------------------------

def decode_cw_event(event: dict[str, Any]) -> dict[str, Any]:
    """
    Decode the native CloudWatch Logs Subscription Filter envelope.

    The `event` structure is:
        { "awslogs": { "data": "<base64-encoded gzip-compressed JSON>" } }

    Returns the decoded log data object:
        {
          "messageType": "DATA_MESSAGE",
          "owner": "123456789012",
          "logGroup": "/aws/lambda/my-function",
          "logStream": "...",
          "subscriptionFilters": [...],
          "logEvents": [ { "id": "...", "timestamp": 1234, "message": "..." }, ... ]
        }

    Raises:
        ValueError: if the envelope is malformed or the payload cannot be decompressed.
    """
    try:
        awslogs_data: str = event["awslogs"]["data"]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"Malformed CloudWatch event envelope — missing 'awslogs.data': {exc}") from exc

    try:
        compressed_bytes: bytes = base64.b64decode(awslogs_data)
    except Exception as exc:
        raise ValueError(f"base64 decode failed: {exc}") from exc

    try:
        raw_json: bytes = gzip.decompress(compressed_bytes)
    except OSError as exc:
        raise ValueError(f"gzip decompression failed: {exc}") from exc

    try:
        log_data: dict[str, Any] = json.loads(raw_json.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON parse failed after decompression: {exc}") from exc

    return log_data


# ---------------------------------------------------------------------------
# Step 2 — Parse REPORT lines and extract metrics
# ---------------------------------------------------------------------------

def parse_report_lines(log_data: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Iterate over log events and return a list of extracted metric dicts for
    every Lambda REPORT line found.

    Each returned dict contains:
        function_name, request_id, duration_ms, billed_duration_ms,
        memory_size_mb, max_memory_used_mb, init_duration_ms (optional),
        log_group, log_stream, event_timestamp_ms, raw_message
    """
    log_group: str = log_data.get("logGroup", "unknown")
    log_stream: str = log_data.get("logStream", "unknown")
    log_events: list[dict[str, Any]] = log_data.get("logEvents", [])

    # Derive monitored function name from log group: /aws/lambda/<name>
    function_name: str = log_group.split("/")[-1] if "/" in log_group else log_group

    extracted: list[dict[str, Any]] = []

    for evt in log_events:
        message: str = evt.get("message", "")
        if "REPORT RequestId:" not in message:
            continue

        match = _REPORT_RE.search(message)
        if not match:
            logger.warning("REPORT line found but regex did not match. Raw: %s", message[:200])
            continue

        groups = match.groupdict()
        metrics: dict[str, Any] = {
            "function_name": function_name,
            "request_id": groups["request_id"],
            "duration_ms": float(groups["duration"]),
            "billed_duration_ms": int(groups["billed_duration"]),
            "memory_size_mb": int(groups["memory_size"]),
            "max_memory_used_mb": int(groups["max_memory_used"]),
            "init_duration_ms": float(groups["init_duration"]) if groups.get("init_duration") else None,
            "log_group": log_group,
            "log_stream": log_stream,
            "event_timestamp_ms": evt.get("timestamp", 0),
            "raw_message": message.strip(),
        }
        extracted.append(metrics)
        logger.info(
            "Parsed REPORT | function=%s request_id=%s duration=%.2f ms mem_used=%d MB",
            function_name,
            metrics["request_id"],
            metrics["duration_ms"],
            metrics["max_memory_used_mb"],
        )

    return extracted


# ---------------------------------------------------------------------------
# Step 3 — DynamoDB baseline read
# ---------------------------------------------------------------------------

def load_baseline(function_name: str) -> dict[str, Any] | None:
    """
    Load the rolling execution baseline for *function_name* from DynamoDB.

    DynamoDB item schema (ForensicStateTable):
        PK (S): function_name
        sample_count        (N) — number of executions recorded
        duration_mean       (N) — running mean of duration_ms
        duration_m2         (N) — Welford M2 accumulator for variance
        memory_mean         (N) — running mean of max_memory_used_mb
        memory_m2           (N) — Welford M2 accumulator for variance
        last_updated        (S) — ISO-8601 timestamp
        schema_version      (N) — for future migrations

    Returns the item dict, or None if no baseline exists yet (cold start).
    Raises ClientError for unrecoverable DynamoDB errors.
    """
    try:
        response = _state_table.get_item(
            Key={"function_name": function_name},
            ConsistentRead=True,
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        logger.error("DynamoDB get_item failed [%s]: %s", code, exc)
        raise

    item = response.get("Item")
    if item is None:
        logger.info("No baseline found for function '%s' — first observation.", function_name)
        return None

    # Deserialise Decimal → float (boto3 returns Decimal for Number types)
    return {
        "sample_count": int(item["sample_count"]),
        "duration_mean": float(item["duration_mean"]),
        "duration_m2": float(item["duration_m2"]),
        "memory_mean": float(item["memory_mean"]),
        "memory_m2": float(item["memory_m2"]),
        "last_updated": str(item.get("last_updated", "")),
        "schema_version": int(item.get("schema_version", 1)),
    }


# ---------------------------------------------------------------------------
# Step 4 — Anomaly screening (Welford online algorithm + Z-score)
# ---------------------------------------------------------------------------

def _welford_variance(m2: float, count: int) -> float:
    """Return sample variance from Welford M2 accumulator. Returns 0 if count < 2."""
    if count < 2:
        return 0.0
    return m2 / (count - 1)


def _z_score(value: float, mean: float, variance: float) -> float:
    """Compute Z-score; returns 0.0 if std-dev is effectively zero."""
    std_dev = math.sqrt(variance) if variance > 0 else 0.0
    if std_dev < 1e-9:
        return 0.0
    return abs((value - mean) / std_dev)


def _deviation_ratio(value: float, mean: float) -> float:
    """Ratio of value to mean; returns 1.0 if mean is zero."""
    if mean < 1e-9:
        return 1.0
    return value / mean


def _welford_update(
    mean: float,
    m2: float,
    count: int,
    new_value: float,
) -> tuple[float, float, int]:
    """
    Welford online algorithm: update running mean and M2 accumulator.
    Returns (new_mean, new_m2, new_count).
    """
    count += 1
    delta = new_value - mean
    mean += delta / count
    delta2 = new_value - mean
    m2 += delta * delta2
    return mean, m2, count


def screen_for_anomaly(
    metrics: dict[str, Any],
    baseline: dict[str, Any] | None,
) -> dict[str, Any]:
    """
    Compare current execution metrics against the historical baseline.

    Returns a result dict:
        {
          "is_anomalous": bool,
          "reasons": list[str],          # human-readable spike descriptions
          "duration_z_score": float,
          "memory_z_score": float,
          "duration_ratio": float,
          "memory_ratio": float,
          "baseline_sample_count": int,
          "updated_baseline": dict,      # Welford-updated values (always computed)
        }

    Anomaly is NOT flagged during the warm-up period (< MIN_BASELINE_SAMPLES),
    so the baseline can stabilise before alerting begins.
    """
    duration = metrics["duration_ms"]
    memory = metrics["max_memory_used_mb"]

    # ---- Bootstrap when there is no prior baseline -------------------------
    if baseline is None:
        new_baseline = {
            "sample_count": 1,
            "duration_mean": duration,
            "duration_m2": 0.0,
            "memory_mean": float(memory),
            "memory_m2": 0.0,
        }
        return {
            "is_anomalous": False,
            "reasons": [],
            "duration_z_score": 0.0,
            "memory_z_score": 0.0,
            "duration_ratio": 1.0,
            "memory_ratio": 1.0,
            "baseline_sample_count": 0,
            "updated_baseline": new_baseline,
        }

    sample_count = baseline["sample_count"]
    dur_mean = baseline["duration_mean"]
    dur_m2 = baseline["duration_m2"]
    mem_mean = baseline["memory_mean"]
    mem_m2 = baseline["memory_m2"]

    # Compute Z-scores / ratios BEFORE updating the baseline
    dur_variance = _welford_variance(dur_m2, sample_count)
    mem_variance = _welford_variance(mem_m2, sample_count)

    dur_z = _z_score(duration, dur_mean, dur_variance)
    mem_z = _z_score(float(memory), mem_mean, mem_variance)
    dur_ratio = _deviation_ratio(duration, dur_mean)
    mem_ratio = _deviation_ratio(float(memory), mem_mean)

    # Determine anomaly during warm-up vs steady-state
    is_anomalous = False
    reasons: list[str] = []

    if sample_count >= MIN_BASELINE_SAMPLES:
        # Steady-state: use Z-score when variance is available, else ratio
        if dur_variance > 0 and dur_z > ANOMALY_Z_SCORE_THRESHOLD:
            is_anomalous = True
            reasons.append(
                f"Duration spike: {duration:.2f} ms "
                f"(Z={dur_z:.2f}, mean={dur_mean:.2f} ms, σ={math.sqrt(dur_variance):.2f})"
            )
        elif dur_variance == 0 and dur_ratio > ANOMALY_RATIO_THRESHOLD:
            is_anomalous = True
            reasons.append(
                f"Duration spike: {duration:.2f} ms "
                f"(ratio={dur_ratio:.2f}×, baseline mean={dur_mean:.2f} ms)"
            )

        if mem_variance > 0 and mem_z > ANOMALY_Z_SCORE_THRESHOLD:
            is_anomalous = True
            reasons.append(
                f"Memory spike: {memory} MB "
                f"(Z={mem_z:.2f}, mean={mem_mean:.2f} MB, σ={math.sqrt(mem_variance):.2f})"
            )
        elif mem_variance == 0 and mem_ratio > ANOMALY_RATIO_THRESHOLD:
            is_anomalous = True
            reasons.append(
                f"Memory spike: {memory} MB "
                f"(ratio={mem_ratio:.2f}×, baseline mean={mem_mean:.2f} MB)"
            )

    # Welford update (applied regardless of anomaly status to keep baseline current)
    new_dur_mean, new_dur_m2, new_count = _welford_update(dur_mean, dur_m2, sample_count, duration)
    new_mem_mean, new_mem_m2, _ = _welford_update(mem_mean, mem_m2, sample_count, float(memory))

    updated_baseline = {
        "sample_count": new_count,
        "duration_mean": new_dur_mean,
        "duration_m2": new_dur_m2,
        "memory_mean": new_mem_mean,
        "memory_m2": new_mem_m2,
    }

    return {
        "is_anomalous": is_anomalous,
        "reasons": reasons,
        "duration_z_score": dur_z,
        "memory_z_score": mem_z,
        "duration_ratio": dur_ratio,
        "memory_ratio": mem_ratio,
        "baseline_sample_count": sample_count,
        "updated_baseline": updated_baseline,
    }


# ---------------------------------------------------------------------------
# Step 5a — Persist updated baseline to DynamoDB (normal path)
# ---------------------------------------------------------------------------

def update_baseline(function_name: str, updated_baseline: dict[str, Any]) -> None:
    """
    Upsert the updated Welford baseline into DynamoDB using a conditional
    expression to avoid clobbering a more recent write (optimistic locking
    based on sample_count).
    """
    from decimal import Decimal  # noqa: PLC0415 — imported here to limit scope

    def _to_decimal(v: float) -> Decimal:
        # Round to 6 d.p. to stay within DynamoDB numeric precision limits
        return Decimal(str(round(v, 6)))

    try:
        _state_table.put_item(
            Item={
                "function_name": function_name,
                "sample_count": updated_baseline["sample_count"],
                "duration_mean": _to_decimal(updated_baseline["duration_mean"]),
                "duration_m2": _to_decimal(updated_baseline["duration_m2"]),
                "memory_mean": _to_decimal(updated_baseline["memory_mean"]),
                "memory_m2": _to_decimal(updated_baseline["memory_m2"]),
                "last_updated": _now_iso(),
                "schema_version": 1,
            },
            # Allow the write only if no newer sample has already been written
            # (i.e. the stored count must still be the one we read, or item is new)
            ConditionExpression=(
                "attribute_not_exists(function_name) OR "
                "sample_count <= :expected_count"
            ),
            ExpressionAttributeValues={
                ":expected_count": updated_baseline["sample_count"] - 1,
            },
        )
        logger.info(
            "Baseline updated for '%s' — sample_count=%d",
            function_name,
            updated_baseline["sample_count"],
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ConditionalCheckFailedException":
            # A concurrent invocation has already written a newer sample; harmless.
            logger.warning(
                "Baseline update skipped for '%s' — conditional check failed (concurrent write).",
                function_name,
            )
        else:
            logger.error("DynamoDB put_item failed [%s]: %s", code, exc)
            raise


# ---------------------------------------------------------------------------
# Step 5b — Anomaly path: persist evidence to S3 + publish SNS event
# ---------------------------------------------------------------------------

def _build_evidence_key(function_name: str, evidence_id: str, event_ts_ms: int) -> str:
    """
    Construct a time-partitioned S3 object key for the sealed evidence package.
    Written to: forensic-evidence  (Object Lock WORM bucket)

    Pattern:
        <function_name>/year=YYYY/month=MM/day=DD/<evidence_id>.json
    """
    dt = datetime.fromtimestamp(event_ts_ms / 1000, tz=timezone.utc) if event_ts_ms else datetime.now(timezone.utc)
    return (
        f"{function_name}/"
        f"year={dt.year}/month={dt.month:02d}/day={dt.day:02d}/"
        f"{evidence_id}.json"
    )


def _build_raw_log_key(function_name: str, request_id: str, event_ts_ms: int) -> str:
    """
    Construct a time-partitioned S3 object key for the raw log line.
    Written to: forensic-log-archive  (3-day expiry scratch bucket)

    Pattern:
        <function_name>/year=YYYY/month=MM/day=DD/<request_id>.txt

    Uses request_id (not evidence_id) so the transient file is directly
    cross-referenceable with CloudWatch request logs.
    """
    dt = datetime.fromtimestamp(event_ts_ms / 1000, tz=timezone.utc) if event_ts_ms else datetime.now(timezone.utc)
    return (
        f"{function_name}/"
        f"year={dt.year}/month={dt.month:02d}/day={dt.day:02d}/"
        f"{request_id}.txt"
    )


def preserve_evidence_to_s3(
    metrics: dict[str, Any],
    analysis_result: dict[str, Any],
    baseline: dict[str, Any] | None,
) -> str:
    """
    Persist forensic artefacts to the two S3 buckets according to their
    distinct retention policies.

    Write 1 — forensic-evidence  (MANDATORY, Object Lock WORM, SSE-KMS)
        The sealed JSON evidence package containing extracted metrics, anomaly
        scores, baseline snapshot, and SHA-256 integrity hashes.  This write
        is the authoritative forensic record; failure raises immediately.

    Write 2 — forensic-log-archive  (OPTIONAL, 3-day lifecycle expiry)
        The raw, unaltered REPORT log line as plain text, written only when
        ENABLE_RAW_LOG_DUAL_WRITE is True.  Useful for short-term
        troubleshooting and log correlation without consuming Object Lock
        retention capacity.  Failure is logged but does NOT abort the function
        or invalidate Write 1.

    Returns:
        The S3 object key of the sealed evidence package in forensic-evidence.

    Raises:
        ClientError: if the primary evidence write (forensic-evidence) fails.
    """
    evidence_id = str(uuid.uuid4())
    now = _now_iso()

    # ------------------------------------------------------------------
    # Build the sealed evidence package
    # ------------------------------------------------------------------
    evidence_package: dict[str, Any] = {
        "schema_version": "1.0",
        "evidence_id": evidence_id,
        "collected_at": now,
        "function_name": metrics["function_name"],
        "request_id": metrics["request_id"],
        "log_group": metrics["log_group"],
        "log_stream": metrics["log_stream"],
        "event_timestamp_ms": metrics["event_timestamp_ms"],
        # Raw evidence embedded in the sealed package (for self-contained forensic record)
        "raw_log_line": metrics["raw_message"],
        "raw_log_sha256": _sha256_hex(metrics["raw_message"]),
        # Extracted metrics
        "metrics": {
            "duration_ms": metrics["duration_ms"],
            "billed_duration_ms": metrics["billed_duration_ms"],
            "memory_size_mb": metrics["memory_size_mb"],
            "max_memory_used_mb": metrics["max_memory_used_mb"],
            "init_duration_ms": metrics["init_duration_ms"],
        },
        # Anomaly context
        "anomaly": {
            "reasons": analysis_result["reasons"],
            "duration_z_score": analysis_result["duration_z_score"],
            "memory_z_score": analysis_result["memory_z_score"],
            "duration_ratio": analysis_result["duration_ratio"],
            "memory_ratio": analysis_result["memory_ratio"],
            "baseline_sample_count": analysis_result["baseline_sample_count"],
            "z_score_threshold_used": ANOMALY_Z_SCORE_THRESHOLD,
            "ratio_threshold_used": ANOMALY_RATIO_THRESHOLD,
        },
        # Baseline snapshot at moment of detection (forensic reproducibility)
        "baseline_snapshot": baseline if baseline else {},
        # Dual-write provenance: populated below if the raw log write succeeds
        "raw_log_archive": None,
    }

    # Compute package integrity hash AFTER all fields are populated
    package_json: str = json.dumps(evidence_package, sort_keys=True)
    evidence_package["package_sha256"] = _sha256_hex(package_json)
    final_body: str = json.dumps(evidence_package, indent=2, sort_keys=True)

    # ------------------------------------------------------------------
    # Write 1: Sealed evidence package → forensic-evidence  (WORM, KMS)
    # ------------------------------------------------------------------
    evidence_key = _build_evidence_key(
        metrics["function_name"],
        evidence_id,
        metrics["event_timestamp_ms"],
    )

    try:
        _s3.put_object(
            Bucket=S3_EVIDENCE_BUCKET,
            Key=evidence_key,
            Body=final_body.encode("utf-8"),
            ContentType="application/json",
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=KMS_KEY_ID,
            # Object Lock mode (COMPLIANCE/GOVERNANCE) is enforced by the
            # Terraform bucket configuration; no ObjectLockMode param needed here
            # unless overriding per-object retention.
            Tagging=(
                f"evidence_id={evidence_id}"
                f"&function_name={metrics['function_name']}"
                f"&request_id={metrics['request_id']}"
                f"&classification=forensic-evidence"
            ),
        )
        logger.info(
            "Sealed evidence package written → s3://%s/%s (evidence_id=%s)",
            S3_EVIDENCE_BUCKET,
            evidence_key,
            evidence_id,
        )
    except ClientError as exc:
        logger.error(
            "PRIMARY evidence write FAILED — s3://%s/%s : %s",
            S3_EVIDENCE_BUCKET,
            evidence_key,
            exc,
        )
        raise  # Propagate: caller must not publish SNS without confirmed evidence

    # ------------------------------------------------------------------
    # Write 2: Raw log line → forensic-log-archive  (transient, 3-day TTL)
    # ------------------------------------------------------------------
    if ENABLE_RAW_LOG_DUAL_WRITE:
        raw_key = _build_raw_log_key(
            metrics["function_name"],
            metrics["request_id"],
            metrics["event_timestamp_ms"],
        )
        # Plain-text body: just the unaltered REPORT line plus a provenance header
        raw_body: str = (
            f"# evidence_id: {evidence_id}\n"
            f"# collected_at: {now}\n"
            f"# raw_log_sha256: {_sha256_hex(metrics['raw_message'])}\n"
            f"{metrics['raw_message']}\n"
        )
        try:
            _s3.put_object(
                Bucket=S3_LOG_ARCHIVE_BUCKET,
                Key=raw_key,
                Body=raw_body.encode("utf-8"),
                ContentType="text/plain",
                # SSE-S3 (AES-256) is sufficient for a short-lived scratch file;
                # the bucket does NOT have Object Lock so KMS is not required.
                ServerSideEncryption="AES256",
                Tagging=(
                    f"evidence_id={evidence_id}"
                    f"&function_name={metrics['function_name']}"
                    f"&request_id={metrics['request_id']}"
                    f"&classification=transient-log"
                    f"&expires_days=3"
                ),
            )
            logger.info(
                "Raw log line dual-written → s3://%s/%s",
                S3_LOG_ARCHIVE_BUCKET,
                raw_key,
            )
        except ClientError as exc:
            # Non-fatal: the sealed evidence package is already safe in
            # forensic-evidence; the raw archive is best-effort only.
            logger.warning(
                "Raw log dual-write FAILED (non-fatal) — s3://%s/%s : %s",
                S3_LOG_ARCHIVE_BUCKET,
                raw_key,
                exc,
            )
    else:
        logger.debug("Raw log dual-write is disabled (ENABLE_RAW_LOG_DUAL_WRITE=false).")

    return evidence_key


def publish_anomaly_event(
    metrics: dict[str, Any],
    analysis_result: dict[str, Any],
    s3_evidence_key: str,
) -> None:
    """
    Publish a high-priority structured anomaly event to the SNS topic for
    downstream fan-out (e.g. to a forensic packager Lambda, SIEM, or PagerDuty).

    Message attributes enable fine-grained SNS subscription filtering.
    """
    event_payload: dict[str, Any] = {
        "event_type": "FORENSIC_ANOMALY_DETECTED",
        "schema_version": "1.0",
        "emitted_at": _now_iso(),
        "function_name": metrics["function_name"],
        "request_id": metrics["request_id"],
        "log_group": metrics["log_group"],
        "log_stream": metrics["log_stream"],
        "event_timestamp_ms": metrics["event_timestamp_ms"],
        "anomaly_reasons": analysis_result["reasons"],
        "metrics": {
            "duration_ms": metrics["duration_ms"],
            "max_memory_used_mb": metrics["max_memory_used_mb"],
        },
        "scores": {
            "duration_z_score": analysis_result["duration_z_score"],
            "memory_z_score": analysis_result["memory_z_score"],
            "duration_ratio": analysis_result["duration_ratio"],
            "memory_ratio": analysis_result["memory_ratio"],
        },
        "evidence": {
            "s3_bucket": S3_EVIDENCE_BUCKET,
            "s3_key": s3_evidence_key,
        },
    }

    subject = (
        f"[FORENSIC ALERT] Anomaly detected in Lambda '{metrics['function_name']}' "
        f"| Request {metrics['request_id']}"
    )[:100]  # SNS subject max 100 chars

    try:
        _sns.publish(
            TopicArn=SNS_ANOMALY_TOPIC_ARN,
            Subject=subject,
            Message=json.dumps(event_payload, indent=2),
            MessageAttributes={
                "event_type": {
                    "DataType": "String",
                    "StringValue": "FORENSIC_ANOMALY_DETECTED",
                },
                "function_name": {
                    "DataType": "String",
                    "StringValue": metrics["function_name"],
                },
                "severity": {
                    "DataType": "String",
                    "StringValue": "HIGH",
                },
            },
        )
        logger.info(
            "Anomaly event published to SNS for function '%s', request_id='%s'",
            metrics["function_name"],
            metrics["request_id"],
        )
    except ClientError as exc:
        logger.error("SNS publish failed: %s", exc)
        raise


# ---------------------------------------------------------------------------
# Primary processing pipeline for a single REPORT metric dict
# ---------------------------------------------------------------------------

def process_single_report(metrics: dict[str, Any]) -> None:
    """
    End-to-end processing pipeline for one parsed REPORT line.

    1. Load baseline from DynamoDB.
    2. Screen for anomaly.
    3a. Normal  → update baseline; done.
    3b. Anomaly → persist S3 evidence, publish SNS event, then still update baseline.
    """
    function_name = metrics["function_name"]

    # --- Load historical baseline (handles missing record gracefully) -------
    try:
        baseline = load_baseline(function_name)
    except ClientError:
        # DynamoDB read failure — log and skip processing to avoid data loss
        logger.error(
            "Skipping processing for '%s' due to DynamoDB read error.",
            function_name,
        )
        return

    # --- Anomaly screening --------------------------------------------------
    analysis_result = screen_for_anomaly(metrics, baseline)

    if analysis_result["is_anomalous"]:
        logger.warning(
            "ANOMALY DETECTED | function=%s request_id=%s reasons=%s",
            function_name,
            metrics["request_id"],
            analysis_result["reasons"],
        )

        # --- Persist forensic evidence to S3 --------------------------------
        try:
            s3_key = preserve_evidence_to_s3(metrics, analysis_result, baseline)
        except ClientError:
            logger.error(
                "Evidence preservation FAILED for request_id='%s'. "
                "Baseline update will still proceed.",
                metrics["request_id"],
            )
            s3_key = None

        # --- Fan-out anomaly event via SNS ----------------------------------
        if s3_key:
            try:
                publish_anomaly_event(metrics, analysis_result, s3_key)
            except ClientError:
                logger.error(
                    "SNS publish FAILED for request_id='%s'. "
                    "Evidence is preserved in S3.",
                    metrics["request_id"],
                )
        else:
            logger.error(
                "SNS publish SKIPPED for request_id='%s' because S3 evidence write failed.",
                metrics["request_id"],
            )

    else:
        logger.info(
            "Normal execution | function=%s request_id=%s "
            "duration=%.2f ms mem=%d MB (baseline_n=%d)",
            function_name,
            metrics["request_id"],
            metrics["duration_ms"],
            metrics["max_memory_used_mb"],
            analysis_result["baseline_sample_count"],
        )

    # --- Always update the baseline (normal and anomaly paths) --------------
    try:
        update_baseline(function_name, analysis_result["updated_baseline"])
    except ClientError:
        logger.error(
            "Baseline update FAILED for function '%s', request_id='%s'.",
            function_name,
            metrics["request_id"],
        )


# ---------------------------------------------------------------------------
# Lambda handler entrypoint
# ---------------------------------------------------------------------------

def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """
    Lambda entrypoint.

    Accepts:
        - Standard CloudWatch Logs Subscription Filter events:
              { "awslogs": { "data": "<base64-gzip-json>" } }
        - Direct test invocations with a pre-decoded 'log_data' key:
              { "log_data": { "logGroup": "...", "logEvents": [...] } }

    Returns:
        { "statusCode": 200, "processed": <int>, "anomalies": <int> }
    """
    logger.info(
        "Analysis & Feature Extraction Lambda invoked | "
        "request_id=%s remaining_ms=%d",
        context.aws_request_id,
        context.get_remaining_time_in_millis(),
    )

    # --- Decode payload -----------------------------------------------------
    if "awslogs" in event:
        try:
            log_data = decode_cw_event(event)
        except ValueError as exc:
            logger.error("Payload decode failed: %s", exc)
            # Return 200 to prevent CloudWatch from redriving a poison-pill message
            return {"statusCode": 200, "error": str(exc), "processed": 0, "anomalies": 0}
    elif "log_data" in event:
        # Direct invocation path for integration testing
        log_data = event["log_data"]
        logger.info("Direct invocation mode (testing).")
    else:
        logger.error("Unrecognised event shape — neither 'awslogs' nor 'log_data' key found.")
        return {"statusCode": 200, "error": "unrecognised_event_shape", "processed": 0, "anomalies": 0}

    # --- Parse REPORT lines -------------------------------------------------
    report_metrics_list = parse_report_lines(log_data)

    if not report_metrics_list:
        logger.info("No REPORT lines found in payload — nothing to process.")
        return {"statusCode": 200, "processed": 0, "anomalies": 0}

    # --- Process each REPORT line -------------------------------------------
    anomaly_count = 0
    processed_count = 0

    for metrics in report_metrics_list:
        # Quick guard: screen anomaly before processing to count
        try:
            baseline = load_baseline(metrics["function_name"])
        except ClientError:
            logger.error("DynamoDB read failed for '%s' — skipping.", metrics["function_name"])
            continue

        analysis_result = screen_for_anomaly(metrics, baseline)

        if analysis_result["is_anomalous"]:
            anomaly_count += 1

        # Delegate to unified pipeline (avoids double DynamoDB read by
        # passing pre-loaded baseline via a thin wrapper)
        _process_with_preloaded_baseline(metrics, baseline, analysis_result)
        processed_count += 1

    logger.info(
        "Processing complete | processed=%d anomalies=%d",
        processed_count,
        anomaly_count,
    )

    return {
        "statusCode": 200,
        "processed": processed_count,
        "anomalies": anomaly_count,
    }


def _process_with_preloaded_baseline(
    metrics: dict[str, Any],
    baseline: dict[str, Any] | None,
    analysis_result: dict[str, Any],
) -> None:
    """
    Internal helper that completes processing using an already-computed
    analysis_result (avoids a redundant DynamoDB read + re-screening).
    """
    function_name = metrics["function_name"]

    if analysis_result["is_anomalous"]:
        logger.warning(
            "ANOMALY DETECTED | function=%s request_id=%s reasons=%s",
            function_name,
            metrics["request_id"],
            analysis_result["reasons"],
        )

        try:
            s3_key = preserve_evidence_to_s3(metrics, analysis_result, baseline)
        except ClientError:
            logger.error(
                "Evidence preservation FAILED for request_id='%s'.",
                metrics["request_id"],
            )
            s3_key = None

        if s3_key:
            try:
                publish_anomaly_event(metrics, analysis_result, s3_key)
            except ClientError:
                logger.error(
                    "SNS publish FAILED for request_id='%s' (evidence in S3).",
                    metrics["request_id"],
                )
        else:
            logger.error(
                "SNS publish SKIPPED — no S3 key available for request_id='%s'.",
                metrics["request_id"],
            )
    else:
        logger.info(
            "Normal execution | function=%s duration=%.2f ms mem=%d MB (n=%d)",
            function_name,
            metrics["duration_ms"],
            metrics["max_memory_used_mb"],
            analysis_result["baseline_sample_count"],
        )

    try:
        update_baseline(function_name, analysis_result["updated_baseline"])
    except ClientError:
        logger.error(
            "Baseline update FAILED for '%s' request_id='%s'.",
            function_name,
            metrics["request_id"],
        )
