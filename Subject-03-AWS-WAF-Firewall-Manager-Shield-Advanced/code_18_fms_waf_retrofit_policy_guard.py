# Topic: AWS Firewall Manager WAFv2 Policy, PREFM/POSTFM Ordering & Retrofit Guard
# Keywords/Synonyms: PutPolicy WAFV2, PREFMManaged, POSTFMManaged, RETROFIT_EXISTING, optimizeUnassociatedWebACL
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [63, 64, 65, 67, 68]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageFmsWafPolicies",
            "Effect": "Allow",
            "Action": [
                "fms:PutPolicy",
                "fms:GetPolicy",
                "fms:DeletePolicy"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} unauthorized.")
    return True

def deploy_fms_waf_v2_policy(fms_client, policy_name, resource_type, first_rule_groups, last_rule_groups, retrofit_existing=True, remediate=True):
    verify_account_lock()
    if not first_rule_groups and not last_rule_groups:
        raise ValueError("RULE BLOCK: At least one PREFM (first) or POSTFM (last) rule group must be defined.")

    managed_service_data = {
        "type": "WAFV2",
        "preProcessRuleGroups": first_rule_groups,
        "postProcessRuleGroups": last_rule_groups,
        "defaultAction": {"type": "ALLOW"},
        "overrideCustomerWebACLAssociation": True,
        "webACLSource": "RETROFIT_EXISTING" if retrofit_existing else "DEFAULT",
        "optimizeUnassociatedWebACL": True
    }

    try:
        resp = fms_client.put_policy(
            Policy={
                "PolicyName": policy_name,
                "SecurityServicePolicyData": {
                    "Type": "WAFV2",
                    "ManagedServiceData": json.dumps(managed_service_data)
                },
                "ResourceType": resource_type,
                "ExcludeResourceTags": False,
                "RemediationEnabled": bool(remediate)
            }
        )
        return resp["Policy"]["PolicyId"]
    except ClientError as exc:
        raise RuntimeError(f"FMS PutPolicy failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(fms_client, policy_id):
    verify_account_lock()
    if not policy_id:
        return False
    try:
        fms_client.delete_policy(PolicyId=policy_id, DeleteAllPolicyResources=True)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
