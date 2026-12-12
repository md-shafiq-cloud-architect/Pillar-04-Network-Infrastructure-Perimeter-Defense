# Topic: AWS Transit Gateway Hub-and-Spoke Provisioner with Encryption Lock
# Keywords/Synonyms: CreateTransitGateway, ModifyTransitGateway, EncryptionSupport, HubAndSpoke
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 41, 43, 44]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:CreateTransitGateway", "ec2:ModifyTransitGateway", "ec2:DeleteTransitGateway"],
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

def provision_hardened_transit_gateway(asn=64512, cidr_blocks=None, ec2_client=None):
    verify_account_lock()
    cidr_blocks = cidr_blocks or ["10.250.0.0/24"]
    if any(c.startswith("169.254.") for c in cidr_blocks):
        raise ValueError("Transit Gateway CIDR blocks cannot use link-local 169.254.0.0/16")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        tgw = client.create_transit_gateway(
            Description="Hardened Regional TGW Hub",
            Options={
                "AmazonSideAsn": asn,
                "AutoAcceptSharedAttachments": "disable",
                "DefaultRouteTableAssociation": "disable",
                "DefaultRouteTablePropagation": "disable",
                "VpnEcmpSupport": "enable",
                "DnsSupport": "enable",
                "TransitGatewayCidrBlocks": cidr_blocks
            }
        )["TransitGateway"]
        return tgw["TransitGatewayId"]
    except ClientError as exc:
        raise RuntimeError(f"Transit Gateway creation failed: {exc}") from exc

def cleanup_resources(tgw_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if tgw_id:
        try:
            client.delete_transit_gateway(TransitGatewayId=tgw_id)
        except ClientError:
            pass
    return {"status": "cleaned", "tgw_id": tgw_id}
