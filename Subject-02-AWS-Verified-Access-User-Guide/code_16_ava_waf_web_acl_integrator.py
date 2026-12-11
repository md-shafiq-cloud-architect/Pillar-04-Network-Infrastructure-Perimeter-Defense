# Topic: AWS WAF Web ACL Association & Perimeter Protection Guard
# Keywords/Synonyms: AWS WAF Integration, AssociateVerifiedAccessInstanceWebAcl, Web ACL ARN, Perimeter Defense
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [5, 7, 8, 59]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VerifiedAccessWafIntegration",
            "Effect": "Allow",
            "Action": [
                "ec2:AssociateVerifiedAccessInstanceWebAcl",
                "ec2:DisassociateVerifiedAccessInstanceWebAcl",
                "ec2:DescribeVerifiedAccessInstanceWebAclAssociations",
                "ec2:GetVerifiedAccessInstanceWebAcl",
                "wafv2:AssociateWebACL",
                "wafv2:DisassociateWebACL"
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

def associate_waf_to_verified_access(wafv2_client, instance_arn, web_acl_arn):
    verify_account_lock()
    if ":verified-access-instance/" not in str(instance_arn):
        raise ValueError("INSTANCE BLOCK: Valid Verified Access Instance ARN is required.")
    if ":wafv2:" not in str(web_acl_arn) or "/webacl/" not in str(web_acl_arn):
        raise ValueError("WAF BLOCK: Invalid AWS WAFv2 Web ACL ARN.")

    try:
        wafv2_client.associate_web_acl(
            WebACLArn=web_acl_arn,
            ResourceArn=instance_arn
        )
        return {"InstanceArn": instance_arn, "WebAclArn": web_acl_arn, "Status": "Associated"}
    except ClientError as exc:
        raise RuntimeError(f"WAF association failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(wafv2_client, instance_arn):
    verify_account_lock()
    if not instance_arn:
        return False
    try:
        wafv2_client.disassociate_web_acl(ResourceArn=instance_arn)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "WAFNonexistentItemException":
            return True
        raise
