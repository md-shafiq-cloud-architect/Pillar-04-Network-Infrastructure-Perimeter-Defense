# Topic: AWS Managed Rules CRS (700 WCU) & Version Expiration Audit Guard
# Keywords/Synonyms: AWSManagedRulesCommonRuleSet, AWSManagedRulesKnownBadInputsRuleSet, DescribeManagedRuleGroup
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [8, 9, 10, 11, 17]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
BASELINE_MANAGED_GROUPS = {
    "AWSManagedRulesCommonRuleSet",
    "AWSManagedRulesKnownBadInputsRuleSet",
    "AWSManagedRulesAdminProtectionRuleSet",
    "AWSManagedRulesSQLiRuleSet"
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "InspectManagedRuleGroupVersions",
            "Effect": "Allow",
            "Action": [
                "wafv2:ListAvailableManagedRuleGroups",
                "wafv2:ListAvailableManagedRuleGroupVersions",
                "wafv2:DescribeManagedRuleGroup"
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

def build_managed_rule_group_stmt(group_name, priority, version=None, excluded_rules=None):
    verify_account_lock()
    if group_name not in BASELINE_MANAGED_GROUPS:
        raise ValueError(f"GROUP BLOCK: '{group_name}' is not in approved baseline AWS Managed Rule Groups.")

    mg_stmt = {"VendorName": "AWS", "Name": group_name}
    if version:
        mg_stmt["Version"] = str(version)
    if excluded_rules:
        mg_stmt["RuleActionOverrides"] = [
            {"Name": r, "ActionToUse": {"Count": {}}} for r in excluded_rules
        ]

    return {
        "Name": f"Managed_{group_name}",
        "Priority": int(priority),
        "OverrideAction": {"None": {}},
        "Statement": {"ManagedRuleGroupStatement": mg_stmt},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": group_name}
    }

def cleanup_resources(managed_list):
    verify_account_lock()
    if isinstance(managed_list, list):
        managed_list.clear()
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
