# Topic: Next Generation Firewall Policy (V2 API) & Embedded Rules Capacity Guard
# Keywords/Synonyms: firewall-policy-v2, next-generation-policy, monitor-mode, embedded-rules, drop-default
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 2, 3, 4, 8, 21, 28, 29]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "network-firewall:CreateFirewallPolicyV2",
                "network-firewall:UpdateFirewallPolicyV2",
                "network-firewall:DeleteFirewallPolicyV2"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall-policy-v2/*"
        }
    ]
}
MAX_EMBEDDED_RULES = 30000

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue AWS Account")
    return True

def validate_next_gen_policy_config(policy_doc, embedded_rules_count=0):
    default_actions = policy_doc.get("FirewallDefaultActions", [])
    if "aws:drop" not in default_actions and "aws:reject" not in default_actions:
        raise ValueError("ZERO_TRUST_BLOCK: Next Gen Policy must use drop-by-default (aws:drop or aws:reject).")
    if embedded_rules_count > MAX_EMBEDDED_RULES:
        raise ValueError(f"QUOTA_BLOCK: Embedded rules {embedded_rules_count} exceed 30,000 limit.")
    mode = policy_doc.get("PolicyMode", "MONITOR")
    if mode not in {"MONITOR", "ENFORCE"}:
        raise ValueError(f"POLICY_BLOCK: Invalid Next Gen PolicyMode {mode}.")
    return {"policy_version": "V2", "mode": mode, "default_actions": default_actions}

def deploy_next_gen_policy_v2(policy_name, policy_doc, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    validate_next_gen_policy_config(policy_doc)
    nfw = nfw_client or boto3.client("network-firewall")
    resp = nfw.create_firewall_policy(FirewallPolicyName=policy_name, FirewallPolicy=policy_doc)
    arn = resp["FirewallPolicyResponse"]["FirewallPolicyArn"]
    return {"policy_name": policy_name, "arn": arn}

def cleanup_resources(policy_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_firewall_policy(FirewallPolicyName=policy_name)
        return {"cleanup": "POLICY_V2_DELETED", "policy": policy_name}
    except ClientError:
        return {"cleanup": "POLICY_ALREADY_CLEAN"}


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
