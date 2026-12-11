# Topic: Cedar Policy Short-Circuiting & Scope Validation Guard
# Keywords/Synonyms: Cedar Policy, Short-Circuiting, has Operator, Undefined Scope, ModifyVerifiedAccessGroupPolicy
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [18, 19, 25, 26, 27, 28]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ApplyValidatedCedarPolicies",
            "Effect": "Allow",
            "Action": [
                "ec2:ModifyVerifiedAccessGroupPolicy",
                "ec2:ModifyVerifiedAccessEndpointPolicy",
                "ec2:GetVerifiedAccessGroupPolicy",
                "ec2:GetVerifiedAccessEndpointPolicy"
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

def validate_and_apply_cedar_policy(ec2_client, group_id, policy_document, enable=True):
    verify_account_lock()
    if "(principal, action, resource)" not in policy_document:
        raise ValueError("CEDAR SCOPE BLOCK: Verified Access Cedar policies require undefined (principal, action, resource) scope.")
    if "context." in policy_document and " has " not in policy_document:
        raise ValueError("SHORT-CIRCUIT BLOCK: Nested context attributes must be guarded with 'has' operator to prevent evaluation errors.")
    if "permit(" in policy_document and "when" not in policy_document:
        raise ValueError("ZERO-TRUST BLOCK: Unconditional permit() statement without 'when' clause is forbidden.")

    try:
        resp = ec2_client.modify_verified_access_group_policy(
            VerifiedAccessGroupId=group_id,
            PolicyEnabled=enable,
            PolicyDocument=policy_document,
            ClientToken=str(uuid.uuid4())
        )
        return resp["PolicyEnabled"]
    except ClientError as exc:
        raise RuntimeError(f"Cedar policy update failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, group_id):
    verify_account_lock()
    if not group_id:
        return False
    try:
        ec2_client.modify_verified_access_group_policy(
            VerifiedAccessGroupId=group_id,
            PolicyEnabled=False,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVerifiedAccessGroupId.NotFound":
            return True
        raise
