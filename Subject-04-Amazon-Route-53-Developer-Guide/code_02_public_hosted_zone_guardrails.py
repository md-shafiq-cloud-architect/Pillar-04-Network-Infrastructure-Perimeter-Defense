# Topic: Public & Advanced Hosted Zone Creation with Change Guardrails
# Keywords/Synonyms: CreateHostedZone, AdvancedHostedZone, DelegationSet, Tagging
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [22, 23, 82]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53:CreateHostedZone", "route53:GetHostedZone", "route53:ChangeTagsForResource", "route53:DeleteHostedZone"],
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

def create_guarded_public_zone(domain_name, tier="ADVANCED", r53_client=None):
    verify_account_lock()
    if domain_name.startswith("*.") or "." not in domain_name:
        raise ValueError("Invalid public hosted zone name")
    if tier not in ("STANDARD", "ADVANCED"):
        raise ValueError("Tier must be STANDARD or ADVANCED")
    client = r53_client or boto3.client("route53")
    try:
        existing = client.list_hosted_zones_by_name(DNSName=domain_name, MaxItems="1").get("HostedZones", [])
        if existing and existing[0]["Name"].rstrip(".") == domain_name.rstrip("."):
            return existing[0]["Id"]
        resp = client.create_hosted_zone(
            Name=domain_name,
            CallerReference=f"lock-{uuid.uuid4()}",
            HostedZoneConfig={"Comment": f"Tier={tier} Guarded Zone", "PrivateZone": False}
        )
        zone_id = resp["HostedZone"]["Id"]
        client.change_tags_for_resource(
            ResourceType="hostedzone",
            ResourceId=zone_id.split("/")[-1],
            AddTags=[{"Key": "GuardrailTier", "Value": tier}]
        )
        return zone_id
    except ClientError as exc:
        raise RuntimeError(f"Public zone creation failed: {exc}") from exc

def cleanup_resources(zone_id=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if zone_id:
        try:
            client.delete_hosted_zone(Id=zone_id)
        except ClientError:
            pass
    return {"status": "cleaned", "zone_id": zone_id}
