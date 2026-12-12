# Topic: DNSSEC KMS Key Signing Key (KSK) & Chain of Trust Enforcer
# Keywords/Synonyms: DNSSEC, EnableHostedZoneDNSSEC, CreateKeySigningKey, ECC_NIST_P256
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [7, 32, 33, 75]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53:CreateKeySigningKey", "route53:EnableHostedZoneDNSSEC", "route53:DisableHostedZoneDNSSEC", "route53:DeleteKeySigningKey"],
            "Resource": "arn:aws:route53:::hostedzone/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def enable_zone_dnssec(zone_id, kms_key_arn, ksk_name="prod-ksk-01", r53_client=None):
    verify_account_lock()
    if ":us-east-1:" not in kms_key_arn:
        raise ValueError("DNSSEC KSK requires KMS key in us-east-1")
    client = r53_client or boto3.client("route53")
    try:
        client.create_key_signing_key(
            CallerReference=f"ksk-{ksk_name}",
            HostedZoneId=zone_id,
            KeyManagementServiceArn=kms_key_arn,
            Name=ksk_name,
            Status="ACTIVE"
        )
        resp = client.enable_hosted_zone_dnssec(HostedZoneId=zone_id)
        return resp["ChangeInfo"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"DNSSEC enable failed: {exc}") from exc

def cleanup_resources(zone_id=None, ksk_name="prod-ksk-01", r53_client=None):
    client = r53_client or boto3.client("route53")
    if zone_id:
        for fn in (
            lambda: client.disable_hosted_zone_dnssec(HostedZoneId=zone_id),
            lambda: client.deactivate_key_signing_key(HostedZoneId=zone_id, Name=ksk_name),
            lambda: client.delete_key_signing_key(HostedZoneId=zone_id, Name=ksk_name)
        ):
            try:
                fn()
            except ClientError:
                pass
    return {"status": "cleaned", "zone_id": zone_id}
