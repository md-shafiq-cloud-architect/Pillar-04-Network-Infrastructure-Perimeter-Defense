# Topic: AWS WAFv2 Rule Priority Ordering & Count-Before-Allow Guard
# Keywords/Synonyms: Rule Priority, RuleActionOverrides, Count Before Allow, Non-Terminating Action, UpdateWebACL
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [1, 3, 22, 36]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WafRulePriorityAndOverrideControl",
            "Effect": "Allow",
            "Action": [
                "wafv2:GetWebACL",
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
        raise PermissionError(f"BLOCKED: Unauthorized account {actual_id}")
    return True

def validate_rule_priorities_and_order(rules):
    verify_account_lock()
    seen_priorities = set()
    first_allow_priority = None

    for r in sorted(rules, key=lambda x: x["Priority"]):
        prio = r["Priority"]
        if prio in seen_priorities:
            raise ValueError(f"PRIORITY BLOCK: Duplicate rule priority {prio} detected.")
        seen_priorities.add(prio)

        action = r.get("Action", {})
        if "Allow" in action and first_allow_priority is None:
            first_allow_priority = prio
        if "Count" in action and first_allow_priority is not None and prio > first_allow_priority:
            raise ValueError("ORDER BLOCK: Non-terminating Count rule placed after terminating Allow rule will never execute.")

    return sorted(rules, key=lambda x: x["Priority"])

def cleanup_resources(wafv2_client, name, scope, acl_id, lock_token, default_action=None):
    verify_account_lock()
    if not acl_id or not lock_token:
        return False
    try:
        wafv2_client.update_web_acl(
            Name=name,
            Scope=scope,
            Id=acl_id,
            DefaultAction=default_action or {"Allow": {}},
            Rules=[],
            VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name},
            LockToken=lock_token
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "WAFNonexistentItemException":
            return True
        raise
