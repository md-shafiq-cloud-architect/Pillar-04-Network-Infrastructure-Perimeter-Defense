# Topic: AWS IAM Identity Center Trust Provider Organization & Region Guard
# Keywords/Synonyms: IAM Identity Center, Trust Provider, AWS Organizations, PolicyReferenceName, User Identity
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [3, 9, 20, 58]

import os
import re
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
MAX_IDC_GROUPS = 1000

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageIdcTrustProviders",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessTrustProvider",
                "ec2:DescribeVerifiedAccessTrustProviders",
                "ec2:DeleteVerifiedAccessTrustProvider",
                "sso:ListInstances",
                "organizations:DescribeOrganization"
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

def create_idc_trust_provider(ec2_client, sso_client, policy_ref_name, description, group_count=10):
    verify_account_lock()
    if not re.match(r"^[a-zA-Z0-9_]{2,32}$", policy_ref_name):
        raise ValueError("POLICY BLOCK: PolicyReferenceName must be alphanumeric/underscore (2-32 chars).")
    if group_count > MAX_IDC_GROUPS:
        raise ValueError(f"QUOTA BLOCK: IAM Identity Center supports max {MAX_IDC_GROUPS} groups.")

    instances = sso_client.list_instances().get("Instances", [])
    if not instances or not instances[0].get("IdentityStoreId"):
        raise ValueError("ORG BLOCK: Organization-level IAM Identity Center instance is required.")

    try:
        resp = ec2_client.create_verified_access_trust_provider(
            TrustProviderType="user",
            UserTrustProviderType="iam-identity-center",
            PolicyReferenceName=policy_ref_name,
            Description=description,
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessTrustProvider"]["VerifiedAccessTrustProviderId"]
    except ClientError as exc:
        raise RuntimeError(f"Failed to create IDC provider: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, trust_provider_id):
    verify_account_lock()
    if not trust_provider_id:
        return False
    try:
        ec2_client.delete_verified_access_trust_provider(
            VerifiedAccessTrustProviderId=trust_provider_id,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVerifiedAccessTrustProviderId.NotFound":
            return True
        raise
