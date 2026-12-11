# Topic: Cross-Account Verified Access Group Sharing via AWS RAM Guard
# Keywords/Synonyms: AWS RAM, Resource Share, Cross-Account Sharing, PutResourcePolicy, Consumer Account
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [12, 13]

import os
import re
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ShareVerifiedAccessGroupRam",
            "Effect": "Allow",
            "Action": [
                "ec2:PutResourcePolicy",
                "ec2:DeleteResourcePolicy",
                "ec2:DescribeVerifiedAccessGroups",
                "ram:CreateResourceShare",
                "ram:DeleteResourceShare",
                "ram:GetResourceShares"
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

def share_verified_access_group_ram(ram_client, share_name, group_arn, target_account_id):
    verify_account_lock()
    if not re.match(r"^\d{12}$", str(target_account_id)):
        raise ValueError("PRINCIPAL BLOCK: Target consumer must be a valid 12-digit AWS Account ID.")
    if ":verified-access-group/" not in group_arn:
        raise ValueError("RESOURCE BLOCK: Only owned Verified Access Group ARNs can be shared.")

    try:
        resp = ram_client.create_resource_share(
            name=share_name,
            resourceArns=[group_arn],
            principals=[str(target_account_id)],
            allowExternalPrincipals=False,
            clientToken=str(uuid.uuid4())
        )
        return resp["resourceShare"]["resourceShareArn"]
    except ClientError as exc:
        raise RuntimeError(f"AWS RAM share failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ram_client, resource_share_arn):
    verify_account_lock()
    if not resource_share_arn:
        return False
    try:
        ram_client.delete_resource_share(
            resourceShareArn=resource_share_arn,
            clientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UnknownResourceException":
            return True
        raise
