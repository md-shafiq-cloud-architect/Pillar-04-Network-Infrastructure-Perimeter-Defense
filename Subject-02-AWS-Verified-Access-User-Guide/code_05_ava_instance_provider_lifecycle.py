# Topic: Verified Access Instance & Trust Provider Attach/Detach Lifecycle Guard
# Keywords/Synonyms: AttachVerifiedAccessTrustProvider, DetachVerifiedAccessTrustProvider, Instance Lifecycle
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [5, 6, 7, 9, 11]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AttachDetachTrustProviders",
            "Effect": "Allow",
            "Action": [
                "ec2:AttachVerifiedAccessTrustProvider",
                "ec2:DetachVerifiedAccessTrustProvider",
                "ec2:DescribeVerifiedAccessInstances",
                "ec2:DescribeVerifiedAccessTrustProviders"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {actual_id}")
    return True

def attach_trust_provider_safely(ec2_client, instance_id, trust_provider_id):
    verify_account_lock()
    if not str(instance_id).startswith("vai-") or not str(trust_provider_id).startswith("vatp-"):
        raise ValueError("ID BLOCK: Invalid Verified Access instance or trust provider prefix.")

    try:
        resp = ec2_client.attach_verified_access_trust_provider(
            VerifiedAccessInstanceId=instance_id,
            VerifiedAccessTrustProviderId=trust_provider_id,
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessTrustProvider"]["VerifiedAccessTrustProviderId"]
    except ClientError as exc:
        raise RuntimeError(f"Attach failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, instance_id, trust_provider_id):
    verify_account_lock()
    if not instance_id or not trust_provider_id:
        return False
    try:
        ec2_client.detach_verified_access_trust_provider(
            VerifiedAccessInstanceId=instance_id,
            VerifiedAccessTrustProviderId=trust_provider_id,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("InvalidVerifiedAccessInstanceId.NotFound", "InvalidVerifiedAccessTrustProviderId.NotFound"):
            return True
        raise
