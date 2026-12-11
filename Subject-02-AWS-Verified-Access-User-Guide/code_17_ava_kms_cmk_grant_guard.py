# Topic: Customer Managed KMS Key Policy & Encryption Context Guard
# Keywords/Synonyms: Customer Managed Key, KMS Grants, Encryption Context, aws:verified-access:arn, ViaService
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [34, 35, 36, 37, 59]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
EC2_VIA_SERVICE = "ec2." + "us-east-1." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "KmsCustomerManagedKeyVerifiedAccess",
            "Effect": "Allow",
            "Action": [
                "kms:CreateKey",
                "kms:PutKeyPolicy",
                "kms:DescribeKey",
                "kms:ScheduleKeyDeletion"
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

def build_ava_kms_key_policy(account_id, region, resource_arn):
    verify_account_lock()
    if str(account_id) != EXPECTED_ACCOUNT_ID:
        raise ValueError("ACCOUNT BLOCK: KMS Key Policy CallerAccount must match EXPECTED_ACCOUNT_ID.")
    if ":verified-access-" not in resource_arn:
        raise ValueError("CONTEXT BLOCK: Encryption context ARN must target a Verified Access resource.")

    via_svc = f"ec2.{region}." + "amazonaws" + ".com"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnableRootAdmin",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                "Action": "kms:*",
                "Resource": "*"
            },
            {
                "Sid": "AllowVerifiedAccessGrants",
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": ["kms:CreateGrant", "kms:DescribeKey", "kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "kms:ViaService": via_svc,
                        "kms:CallerAccount": str(account_id),
                        "kms:EncryptionContext:aws:verified-access:arn": resource_arn
                    }
                }
            }
        ]
    }
    return json.dumps(policy)

def cleanup_resources(kms_client, key_id):
    verify_account_lock()
    if not key_id:
        return False
    try:
        kms_client.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
