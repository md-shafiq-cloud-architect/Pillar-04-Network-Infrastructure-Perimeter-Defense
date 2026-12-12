# Topic: Transit Gateway 1:1 Stateless NAT for Overlapping CIDRs & CGNAT
# Keywords/Synonyms: ModifyTransitGatewayAttachmentNatConfiguration, 1to1NAT, CGNAT, OverlappingIPs
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [49, 55]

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
                "ec2:ModifyTransitGatewayAttachmentNatConfiguration",
                "ec2:GetTransitGatewayAttachmentNatConfiguration"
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

def configure_tgw_1to1_nat(attachment_id, original_cidr, nat_cidr, ec2_client=None):
    verify_account_lock()
    orig_mask = original_cidr.split("/")[-1]
    nat_mask = nat_cidr.split("/")[-1]
    if orig_mask != nat_mask:
        raise ValueError(f"1:1 NAT requires equal prefix lengths: /{orig_mask} != /{nat_mask}")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        resp = client.modify_transit_gateway_attachment_nat_configuration(
            TransitGatewayAttachmentId=attachment_id,
            NatGatewaySupport="enable",
            NatGatewayRules=[{"RuleNumber": 100, "MatchSourceCidr": original_cidr, "NatCidr": nat_cidr}]
        )
        return resp["TransitGatewayAttachmentId"]
    except ClientError as exc:
        raise RuntimeError(f"TGW 1:1 NAT configuration failed: {exc}") from exc

def cleanup_resources(attachment_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if attachment_id:
        try:
            client.modify_transit_gateway_attachment_nat_configuration(
                TransitGatewayAttachmentId=attachment_id,
                NatGatewaySupport="disable",
                ResetNatGatewayRules=True
            )
        except ClientError:
            pass
    return {"status": "cleaned", "attachment_id": attachment_id}
