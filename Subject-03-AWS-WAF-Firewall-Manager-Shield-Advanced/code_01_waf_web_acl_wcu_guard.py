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
