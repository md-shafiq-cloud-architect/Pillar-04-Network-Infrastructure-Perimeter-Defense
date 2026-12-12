# Topic: Transit Gateway VPC Attachment with Appliance Mode Flow Symmetry
# Keywords/Synonyms: CreateTransitGatewayVpcAttachment, ApplianceModeSupport, FlowSymmetry
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [3, 41, 42, 43, 44]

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
                "ec2:CreateTransitGatewayVpcAttachment",
                "ec2:ModifyTransitGatewayVpcAttachment",
                "ec2:DeleteTransitGatewayVpcAttachment"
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

def attach_inspection_vpc_symmetric(tgw_id, vpc_id, subnet_ids, ec2_client=None):
    verify_account_lock()
    if len(subnet_ids) < 2:
        raise ValueError("Inspection VPC attachment requires at least 2 AZ subnets")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        att = client.create_transit_gateway_vpc_attachment(
            TransitGatewayId=tgw_id,
            VpcId=vpc_id,
            SubnetIds=subnet_ids,
            Options={
                "DnsSupport": "enable",
                "Ipv6Support": "enable",
                "ApplianceModeSupport": "enable"
            }
        )["TransitGatewayVpcAttachment"]
        return att["TransitGatewayAttachmentId"]
    except ClientError as exc:
        raise RuntimeError(f"Inspection VPC attachment failed: {exc}") from exc

def cleanup_resources(attachment_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if attachment_id:
        try:
            client.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id)
        except ClientError:
            pass
    return {"status": "cleaned", "attachment_id": attachment_id}
