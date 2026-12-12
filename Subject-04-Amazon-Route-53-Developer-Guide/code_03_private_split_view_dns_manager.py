# Topic: Private Split-View DNS Hosted Zone & Multi-VPC Association
# Keywords/Synonyms: PrivateHostedZone, SplitHorizonDNS, AssociateVPCWithHostedZone
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [23, 24, 75]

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
            "Action": ["route53:CreateHostedZone", "route53:AssociateVPCWithHostedZone", "route53:DisassociateVPCFromHostedZone", "ec2:DescribeVpcs"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def provision_private_split_zone(domain_name, vpc_id, region="us-east-1", r53_client=None):
    verify_account_lock()
    if not vpc_id or not vpc_id.startswith("vpc-"):
        raise ValueError("Valid VPC ID is required for private hosted zone")
    if not domain_name or "." not in domain_name:
        raise ValueError("Invalid internal domain name")
    client = r53_client or boto3.client("route53")
    try:
        resp = client.create_hosted_zone(
            Name=domain_name,
            VPC={"VPCRegion": region, "VPCId": vpc_id},
            CallerReference=f"priv-{uuid.uuid4()}",
            HostedZoneConfig={"Comment": "Split-View Private Zone", "PrivateZone": True}
        )
        return resp["HostedZone"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Private zone creation failed: {exc}") from exc

def cleanup_resources(zone_id=None, secondary_vpc=None, region="us-east-1", r53_client=None):
    client = r53_client or boto3.client("route53")
    if zone_id and secondary_vpc:
        try:
            client.disassociate_vpc_from_hosted_zone(
                HostedZoneId=zone_id, VPC={"VPCRegion": region, "VPCId": secondary_vpc}
            )
        except ClientError:
            pass
    if zone_id:
        try:
            client.delete_hosted_zone(Id=zone_id)
        except ClientError:
            pass
    return {"status": "cleaned", "zone_id": zone_id}
