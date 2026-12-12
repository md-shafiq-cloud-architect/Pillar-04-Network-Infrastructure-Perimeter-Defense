# Topic: Transit Gateway Cross-Region Peering with Multipath Resilience & Dynamic BGP
# Keywords/Synonyms: CreateTransitGatewayPeeringAttachment, MultipathResilience, DynamicBGP
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [42, 46]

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
                "ec2:CreateTransitGatewayPeeringAttachment",
                "ec2:ModifyTransitGatewayPeeringAttachment",
                "ec2:DeleteTransitGatewayPeeringAttachment"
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

def create_resilient_tgw_peering(local_tgw_id, peer_tgw_id, peer_region, local_region="us-east-1", ec2_client=None):
    verify_account_lock()
    if peer_region == local_region:
        raise ValueError("Multipath resilience requires distinct AWS Regions for peering")
    client = ec2_client or boto3.client("ec2", region_name=local_region)
    try:
        att = client.create_transit_gateway_peering_attachment(
            TransitGatewayId=local_tgw_id,
            PeerTransitGatewayId=peer_tgw_id,
            PeerAccountId=EXPECTED_ACCOUNT_ID,
            PeerRegion=peer_region
        )["TransitGatewayPeeringAttachment"]
        att_id = att["TransitGatewayAttachmentId"]
        client.modify_transit_gateway_peering_attachment(
            TransitGatewayAttachmentId=att_id,
            Options={"MultipathResilience": "enable", "DynamicRouting": "enable"}
        )
        return att_id
    except ClientError as exc:
        raise RuntimeError(f"Cross-region TGW peering failed: {exc}") from exc

def cleanup_resources(attachment_id=None, local_region="us-east-1", ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name=local_region)
    if attachment_id:
        try:
            client.delete_transit_gateway_peering_attachment(TransitGatewayAttachmentId=attachment_id)
        except ClientError:
            pass
    return {"status": "cleaned", "attachment_id": attachment_id}
