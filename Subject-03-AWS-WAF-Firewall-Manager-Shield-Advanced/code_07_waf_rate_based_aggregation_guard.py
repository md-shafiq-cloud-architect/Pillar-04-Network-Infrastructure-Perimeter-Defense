# Topic: Rate-Based Rule Guard (60s-600s Window, Aggregation Keys & Non-Allow Lock)
# Keywords/Synonyms: RateBasedStatement, EvaluationWindowSec, AggregateKeyType, Non-Allow Action, ScopeDownStatement
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [7, 8, 23]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_WINDOWS = {60, 120, 300, 600}
ALLOWED_RATE_ACTIONS = {"Block", "Count", "Captcha", "Challenge"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageRateBasedRules",
            "Effect": "Allow",
            "Action": [
                "wafv2:GetRateBasedStatementManagedKeys",
                "wafv2:UpdateWebACL"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} failed lock.")
    return True

def build_rate_based_rule(name, priority, limit, window_sec=300, agg_type="IP", action_type="Block", scope_down=None):
    verify_account_lock()
    if int(limit) < 10:
        raise ValueError("LIMIT BLOCK: Rate-based threshold must be at least 10 requests.")
    if int(window_sec) not in ALLOWED_WINDOWS:
        raise ValueError(f"WINDOW BLOCK: EvaluationWindowSec must be one of {sorted(ALLOWED_WINDOWS)}.")
    if action_type not in ALLOWED_RATE_ACTIONS:
        raise ValueError(f"ACTION BLOCK: Rate-based rule cannot use '{action_type}'; only Block/Count/Captcha/Challenge allowed.")
    if agg_type == "CONSTANT" and not scope_down:
        raise ValueError("SCOPE BLOCK: AggregateKeyType 'CONSTANT' requires a mandatory ScopeDownStatement.")

    stmt = {
        "Limit": int(limit),
        "EvaluationWindowSec": int(window_sec),
        "AggregateKeyType": agg_type
    }
    if scope_down:
        stmt["ScopeDownStatement"] = scope_down

    return {
        "Name": name,
        "Priority": int(priority),
        "Action": {action_type: {}},
        "Statement": {"RateBasedStatement": stmt},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}
    }

def cleanup_resources(rate_rules):
    verify_account_lock()
    if isinstance(rate_rules, list):
        rate_rules.clear()
    return True


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
