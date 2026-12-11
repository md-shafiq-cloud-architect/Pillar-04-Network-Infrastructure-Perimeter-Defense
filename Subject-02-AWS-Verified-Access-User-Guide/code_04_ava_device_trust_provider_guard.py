# Topic: Device-Based Trust Provider Guard (CrowdStrike, Jamf, JumpCloud)
# Keywords/Synonyms: Device Trust Provider, CrowdStrike, Jamf, JumpCloud, DeviceValidationDomain, TenantId
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [11, 12, 21, 22, 23]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SUPPORTED_DEVICE_PROVIDERS = {"crowdstrike", "jamf", "jumpcloud"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageDeviceTrustProviders",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessTrustProvider",
                "ec2:ModifyVerifiedAccessTrustProvider",
                "ec2:DescribeVerifiedAccessTrustProviders",
                "ec2:DeleteVerifiedAccessTrustProvider"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} failed zero-trust lock.")
    return True

def create_device_trust_provider(ec2_client, provider_name, tenant_id, policy_ref_name, description="Device Posture"):
    verify_account_lock()
    provider_clean = provider_name.lower().strip()
    if provider_clean not in SUPPORTED_DEVICE_PROVIDERS:
        raise ValueError(f"PROVIDER BLOCK: Unsupported device trust provider '{provider_name}'.")
    if not tenant_id or len(str(tenant_id).strip()) < 6:
        raise ValueError("TENANT BLOCK: Valid TenantId is mandatory for device posture verification.")

    try:
        resp = ec2_client.create_verified_access_trust_provider(
            TrustProviderType="device",
            DeviceTrustProviderType=provider_clean,
            DeviceOptions={"TenantId": str(tenant_id).strip()},
            PolicyReferenceName=policy_ref_name,
            Description=description,
            ClientToken=str(uuid.uuid4())
        )
        provider = resp["VerifiedAccessTrustProvider"]
        return provider["VerifiedAccessTrustProviderId"]
    except ClientError as exc:
        raise RuntimeError(f"Device provider failure: {exc.response['Error']['Message']}") from exc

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
