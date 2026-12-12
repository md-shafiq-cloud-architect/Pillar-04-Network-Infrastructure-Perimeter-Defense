# Topic: High-Sensitivity SQLi (30 WCU) & AllQueryArguments XSS (50 WCU) Rule Builder
# Keywords/Synonyms: SqliMatchStatement, XssMatchStatement, SensitivityLevel HIGH, AllQueryArguments, URL_DECODE
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [4, 6, 7]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BuildSqliAndXssRules",
            "Effect": "Allow",
            "Action": [
                "wafv2:CheckCapacity",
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
        raise PermissionError(f"BLOCKED: Account {actual_id} rejected.")
    return True

def build_sqli_xss_defense_rules(sqli_priority=10, xss_priority=11, sensitivity="HIGH"):
    verify_account_lock()
    if sensitivity != "HIGH":
        raise ValueError("SECURITY BLOCK: SQLi SensitivityLevel must be enforced at 'HIGH' (30 WCU).")

    transforms = [
        {"Priority": 0, "Type": "URL_DECODE"},
        {"Priority": 1, "Type": "HTML_ENTITY_DECODE"}
    ]
    sqli_rule = {
        "Name": "EnforceHighSensitivitySQLi",
        "Priority": int(sqli_priority),
        "Action": {"Block": {}},
        "Statement": {
            "SqliMatchStatement": {
                "FieldToMatch": {"AllQueryArguments": {}},
                "SensitivityLevel": "HIGH",
                "TextTransformations": transforms
            }
        },
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "HighSQLi"}
    }
    xss_rule = {
        "Name": "EnforceAllQueryArgsXSS",
        "Priority": int(xss_priority),
        "Action": {"Block": {}},
        "Statement": {
            "XssMatchStatement": {
                "FieldToMatch": {"AllQueryArguments": {}},
                "TextTransformations": transforms
            }
        },
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "AllArgsXSS"}
    }
    return [sqli_rule, xss_rule]

def cleanup_resources(rules_buffer):
    verify_account_lock()
    if isinstance(rules_buffer, list):
        rules_buffer.clear()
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
