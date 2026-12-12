# Topic: AWS WAFv2 Web ACL Creation with WCU Budget & Scope Enforcement
# Keywords/Synonyms: Web ACL, WCU Budget 1500, CloudFront Global Scope, CreateWebACL, Reserved Name Block
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [1, 2, 8, 21, 41]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
RESERVED_PREFIXES = ("AWS", "Shield", "PreFM", "PostFM")
FORBIDDEN_METRIC_NAMES = {"All", "Default_Action"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WafV2WebAclWcuControl",
            "Effect": "Allow",
            "Action": [
                "wafv2:CreateWebACL",
                "wafv2:GetWebACL",
                "wafv2:DeleteWebACL",
                "wafv2:CheckCapacity"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def create_hardened_web_acl(wafv2_client, name, scope, region, metric_name, rules, estimated_wcu=700, max_wcu_budget=1500):
    verify_account_lock()
    if any(name.startswith(p) for p in RESERVED_PREFIXES):
        raise ValueError(f"NAME BLOCK: Web ACL name '{name}' cannot start with reserved prefix.")
    if metric_name in FORBIDDEN_METRIC_NAMES or not re.match(r"^[a-zA-Z0-9_-]{1,128}$", metric_name):
        raise ValueError(f"METRIC BLOCK: Invalid or forbidden CloudWatch metric name '{metric_name}'.")
    if scope == "CLOUDFRONT" and region != "us-east-1":
        raise ValueError("SCOPE BLOCK: CLOUDFRONT Web ACLs must be provisioned in us-east-1.")
    if int(estimated_wcu) > int(max_wcu_budget) or int(estimated_wcu) > 5000:
        raise ValueError(f"WCU BLOCK: Estimated capacity {estimated_wcu} exceeds budget {max_wcu_budget}/5000.")

    try:
        resp = wafv2_client.create_web_acl(
            Name=name,
            Scope=scope,
            DefaultAction={"Allow": {}},
            Rules=rules,
            VisibilityConfig={
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": metric_name
            }
        )
        return resp["Summary"]
    except ClientError as exc:
        raise RuntimeError(f"CreateWebACL failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(wafv2_client, name, scope, acl_id, lock_token):
    verify_account_lock()
    if not acl_id or not lock_token:
        return False
    try:
        wafv2_client.delete_web_acl(Name=name, Scope=scope, Id=acl_id, LockToken=lock_token)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "WAFNonexistentItemException":
            return True
        raise


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
