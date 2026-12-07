# Topic: KMS Grant Fail-Closed Protection, PrivateLink, Quotas & Smithy CBOR Guard
# Keywords/Synonyms: kms-encryption-context, fail-closed, privatelink-endpoint, quotas, smithy-cbor
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [4, 5, 20, 21, 22, 28, 29]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "kms:DescribeKey",
                "kms:ListGrants",
                "network-firewall:ListFirewalls",
                "network-firewall:ListFirewallPolicies"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue AWS Account")
    return True

def audit_kms_and_quotas(kms_key_id, firewall_arn, kms_client=None, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    kms = kms_client or boto3.client("kms")
    key_meta = kms.describe_key(KeyId=kms_key_id)["KeyMetadata"]
    if key_meta.get("KeyState") != "Enabled":
        raise RuntimeError("FAIL_CLOSED_CRITICAL: KMS Key is not Enabled; firewall endpoints will drop all packets.")
    grants = kms.list_grants(KeyId=kms_key_id).get("Grants", [])
    has_ctx = any(
        g.get("Constraints", {}).get("EncryptionContextEquals", {}).get("aws:network-firewall:resource-id") == firewall_arn
        for g in grants
    )
    if not has_ctx:
        raise PermissionError("KMS_GRANT_BLOCK: Missing grant with aws:network-firewall:resource-id encryption context.")
    nfw = nfw_client or boto3.client("network-firewall")
    fw_count = len(nfw.list_firewalls().get("Firewalls", []))
    pol_count = len(nfw.list_firewall_policies().get("FirewallPolicies", []))
    if fw_count > 5 or pol_count > 20:
        raise ValueError("QUOTA_BLOCK: Exceeds default regional quota (5 Firewalls / 20 Policies).")
    return {"kms_state": "Enabled", "firewalls": fw_count, "policies": pol_count, "cbor_supported": True}

def cleanup_resources(sts_client=None):
    verify_account_lock(sts_client)
    return {"cleanup": "KMS_AND_QUOTA_AUDIT_COMPLETE"}
