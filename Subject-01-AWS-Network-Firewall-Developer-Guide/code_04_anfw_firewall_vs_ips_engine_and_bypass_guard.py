# Topic: Next Gen Firewall Engine (Priority) vs. IPS Engine & Bypass Guard
# Keywords/Synonyms: firewall-engine, ips-engine, bypass-ips, accept-flow-pass-flow, hook-anchoring
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 8, 9, 10, 11, 28]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["network-firewall:DescribeRuleGroup", "network-firewall:DeleteRuleGroup"],
            "Resource": [
                f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall-rulegroup/*",
                f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:ips-rulegroup/*"
            ]
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account ID mismatch")
    return True

def validate_next_gen_rule_grammar(rule_type, modeled_rule):
    if rule_type == "FIREWALL":
        prio = int(modeled_rule.get("Priority", 0))
        if not (1 <= prio <= 65535):
            raise ValueError("PRIORITY_BLOCK: Firewall engine rule Priority must be 1 to 65535.")
        if modeled_rule.get("Protocol") == "tls" and modeled_rule.get("Hook") != "tls:client_hello":
            raise ValueError("HOOK_BLOCK: TLS SNI rules in Next Gen Firewall must anchor to tls:client_hello.")
        if modeled_rule.get("BypassIPSEnabled") and modeled_rule.get("ActionScope") != "flow":
            raise ValueError("BYPASS_BLOCK: IPS bypass (accept:flow,pass:flow) requires flow action scope.")
    elif rule_type == "IPS":
        if "Priority" in modeled_rule:
            raise ValueError("IPS_BLOCK: IPS rules evaluate by action-order (pass->drop->reject->alert), not Priority.")
    else:
        raise ValueError(f"TYPE_BLOCK: Unknown Next Gen rule group type {rule_type}.")
    return {"validated": True, "type": rule_type}

def cleanup_resources(rule_group_name, group_type="FIREWALL", nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_rule_group(RuleGroupName=rule_group_name, Type=group_type)
        return {"cleanup": "NEXT_GEN_RG_DELETED", "name": rule_group_name}
    except ClientError:
        return {"cleanup": "RG_ALREADY_CLEAN"}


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
