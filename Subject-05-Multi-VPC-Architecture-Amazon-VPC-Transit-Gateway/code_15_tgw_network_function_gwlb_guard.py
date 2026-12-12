# Topic: Transit Gateway Network Function Attachment (GWLB / Network Firewall)
# Keywords/Synonyms: CreateTransitGatewayNetworkFunctionAttachment, GWLB, StaticRouteOnly
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [42, 45, 55]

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
                "ec2:CreateTransitGatewayNetworkFunctionAttachment",
                "ec2:DeleteTransitGatewayNetworkFunctionAttachment",
                "ec2:CreateTransitGatewayRoute"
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

def attach_gwlb_network_function(tgw_id, vpc_id, subnet_ids, service_id, ec2_client=None):
    verify_account_lock()
    if not service_id.startswith("vpce-svc-"):
        raise ValueError("Valid GWLB VPC Endpoint Service ID (vpce-svc-*) required")
    if len(subnet_ids) < 2:
        raise ValueError("Multi-AZ high availability requires at least 2 subnets")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        resp = client.create_transit_gateway_network_function_attachment(
            TransitGatewayId=tgw_id,
            VpcId=vpc_id,
            SubnetIds=subnet_ids,
            ServiceId=service_id
        )
        return resp["TransitGatewayNetworkFunctionAttachment"]["TransitGatewayAttachmentId"]
    except ClientError as exc:
        raise RuntimeError(f"Network function attachment failed: {exc}") from exc

def cleanup_resources(attachment_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if attachment_id:
        try:
            client.delete_transit_gateway_network_function_attachment(TransitGatewayAttachmentId=attachment_id)
        except ClientError:
            pass
    return {"status": "cleaned", "attachment_id": attachment_id}
