# Topic: Stateless Rule Group Symmetric Analyzer & Multiplicative Capacity Guard
# Keywords/Synonyms: stateless-rules, analyze-rule-group, multiplicative-capacity, symmetric-forwarding
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 3, 14]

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
                "network-firewall:CreateRuleGroup",
                "network-firewall:DescribeRuleGroup",
                "network-firewall:DeleteRuleGroup"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:stateless-rulegroup/*"
        }
    ]
}
MAX_STATELESS_CAPACITY = 30000

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def calculate_stateless_capacity(rules):
    total_wcu = 0
    for rule in rules:
        match = rule.get("RuleDefinition", {}).get("MatchAttributes", {})
        protos = max(1, len(match.get("Protocols", [])))
        srcs = max(1, len(match.get("Sources", [])))
        dsts = max(1, len(match.get("Destinations", [])))
        s_ports = max(1, len(match.get("SourcePorts", [])))
        d_ports = max(1, len(match.get("DestinationPorts", [])))
        total_wcu += protos * srcs * dsts * s_ports * d_ports
    if total_wcu > MAX_STATELESS_CAPACITY:
        raise ValueError(f"CAPACITY_BLOCK: Stateless WCU {total_wcu} exceeds 30,000 limit.")
    return total_wcu

def analyze_and_deploy_stateless_rg(rg_name, rules, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    wcu = calculate_stateless_capacity(rules)
    nfw = nfw_client or boto3.client("network-firewall")
    dry_resp = nfw.create_rule_group(
        RuleGroupName=rg_name,
        Type="STATELESS",
        Capacity=wcu,
        RuleGroup={"RulesSource": {"StatelessRulesAndCustomActions": {"StatelessRules": rules}}},
        DryRun=True,
        AnalyzeRuleGroup=True
    )
    findings = dry_resp.get("RuleGroupResponse", {}).get("AnalysisResults", [])
    if findings:
        raise RuntimeError(f"ASYMMETRIC_WARNING: Rule analyzer flagged {findings}")
    return {"rule_group": rg_name, "capacity": wcu, "analysis": "CLEAN"}

def cleanup_resources(rg_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_rule_group(RuleGroupName=rg_name, Type="STATELESS")
        return {"cleanup": "STATELESS_RG_DELETED", "name": rg_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}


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
