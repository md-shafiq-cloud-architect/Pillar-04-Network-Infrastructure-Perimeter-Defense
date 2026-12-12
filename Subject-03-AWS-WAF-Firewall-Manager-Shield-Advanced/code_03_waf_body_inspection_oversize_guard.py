# Topic: Body Inspection Size Limit (8KB ALB vs 64KB CloudFront) & Oversize Block Guard
# Keywords/Synonyms: Body Inspection Limit, OversizeHandling, SizeConstraintStatement, 8KB ALB Limit, 64KB CloudFront
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [4, 7, 21, 41]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
RESOURCE_BODY_LIMITS = {
    "ALB": 8192,
    "APPSYNC": 8192,
    "CLOUDFRONT": 65536,
    "APIGATEWAY": 65536,
    "COGNITO": 65536,
    "APPRUNNER": 65536,
    "VERIFIED_ACCESS": 65536
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BuildOversizeGuardRules",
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

def build_oversize_protection_rule(resource_type, priority=1, requested_limit_bytes=8192):
    verify_account_lock()
    rtype = resource_type.upper().strip()
    if rtype not in RESOURCE_BODY_LIMITS:
        raise ValueError(f"RESOURCE BLOCK: Unsupported WAF resource type '{resource_type}'.")
    max_allowed = RESOURCE_BODY_LIMITS[rtype]
    if int(requested_limit_bytes) > max_allowed:
        raise ValueError(f"LIMIT BLOCK: {rtype} supports max {max_allowed} bytes body inspection, requested {requested_limit_bytes}.")

    return {
        "Name": f"BlockOversizeBody_{rtype}",
        "Priority": int(priority),
        "Action": {"Block": {}},
        "Statement": {
            "SizeConstraintStatement": {
                "FieldToMatch": {"Body": {"OversizeHandling": "MATCH"}},
                "ComparisonOperator": "GT",
                "Size": int(requested_limit_bytes),
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}]
            }
        },
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": f"Oversize_{rtype}"}
    }

def cleanup_resources(rule_registry):
    verify_account_lock()
    if isinstance(rule_registry, list):
        rule_registry.clear()
    return True
