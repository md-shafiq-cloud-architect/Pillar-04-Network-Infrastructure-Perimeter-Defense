# Topic: Transit Gateway Multicast Domain & IGMPv2 Source/Member Guard
# Keywords/Synonyms: CreateTransitGatewayMulticastDomain, IGMPv2, MulticastGroup, NitroSender
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [49, 50, 55]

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
            "Action": [
                "ec2:CreateTransitGatewayMulticastDomain",
                "ec2:AssociateTransitGatewayMulticastDomain",
                "ec2:DisassociateTransitGatewayMulticastDomain",
                "ec2:DeleteTransitGatewayMulticastDomain"
            ],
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

def provision_igmpv2_multicast_domain(tgw_id, igmpv2="enable", static_sources="disable", ec2_client=None):
    verify_account_lock()
    if igmpv2 == "enable" and static_sources == "enable":
        raise ValueError("Igmpv2Support and StaticSourcesSupport are mutually exclusive")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        dom = client.create_transit_gateway_multicast_domain(
            TransitGatewayId=tgw_id,
            Options={
                "Igmpv2Support": igmpv2,
                "StaticSourcesSupport": static_sources,
                "AutoAcceptSharedAssociations": "disable"
            }
        )["TransitGatewayMulticastDomain"]
        return dom["TransitGatewayMulticastDomainId"]
    except ClientError as exc:
        raise RuntimeError(f"Multicast domain creation failed: {exc}") from exc

def cleanup_resources(domain_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if domain_id:
        try:
            client.delete_transit_gateway_multicast_domain(TransitGatewayMulticastDomainId=domain_id)
        except ClientError:
            pass
    return {"status": "cleaned", "domain_id": domain_id}
