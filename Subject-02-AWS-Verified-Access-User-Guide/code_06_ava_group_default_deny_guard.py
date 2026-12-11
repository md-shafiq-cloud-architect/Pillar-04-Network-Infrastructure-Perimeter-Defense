# Topic: Verified Access Group Creation with Zero-Trust Default-Deny Enforcement
# Keywords/Synonyms: Verified Access Group, CreateVerifiedAccessGroup, Default Deny, Cedar Policy Document
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [3, 5, 12, 13, 14, 25]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageVerifiedAccessGroups",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessGroup",
                "ec2:ModifyVerifiedAccessGroup",
                "ec2:ModifyVerifiedAccessGroupPolicy",
                "ec2:DescribeVerifiedAccessGroups",
                "ec2:DeleteVerifiedAccessGroup"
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

def create_hardened_verified_access_group(ec2_client, instance_id, description, policy_doc=None, kms_key_arn=None):
    verify_account_lock()
    if not str(instance_id).startswith("vai-"):
        raise ValueError("INSTANCE BLOCK: Valid VerifiedAccessInstanceId (vai-*) is required.")
    if policy_doc and "permit(" in policy_doc and "when" not in policy_doc:
        raise ValueError("POLICY BLOCK: Unconditional permit() without 'when' clause violates Zero Trust.")

    params = {
        "VerifiedAccessInstanceId": instance_id,
        "Description": description,
        "ClientToken": str(uuid.uuid4())
    }
    if policy_doc:
        params["PolicyDocument"] = policy_doc
    if kms_key_arn:
        params["SseSpecification"] = {"CustomerManagedKeyEnabled": True, "KmsKeyArn": kms_key_arn}

    try:
        resp = ec2_client.create_verified_access_group(**params)
        return resp["VerifiedAccessGroup"]["VerifiedAccessGroupId"]
    except ClientError as exc:
        raise RuntimeError(f"Group creation error: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, group_id):
    verify_account_lock()
    if not group_id:
        return False
    try:
        ec2_client.delete_verified_access_group(
            VerifiedAccessGroupId=group_id,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVerifiedAccessGroupId.NotFound":
            return True
        raise
