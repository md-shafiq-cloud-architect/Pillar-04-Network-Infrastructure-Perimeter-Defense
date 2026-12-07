# Topic: Transit Gateway-Attached Firewall & Cross-Account AWS RAM Sharing Guard
# Keywords/Synonyms: tgw-attached-firewall, appliance-mode, aws-ram, az-id-alignment, static-routes
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [4, 5, 20, 30, 31]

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
                "network-firewall:AcceptNetworkFirewallTransitGatewayAttachment",
                "ec2:DescribeTransitGatewayAttachments",
                "ram:GetResourceShares"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def validate_tgw_firewall_and_ram_alignment(appliance_mode_enabled, owner_az_ids, consumer_az_ids, has_tls_inspection=False):
    if not appliance_mode_enabled:
        raise ValueError("TGW_BLOCK: Transit Gateway ApplianceMode must be enabled to prevent asymmetric drops.")
    if has_tls_inspection:
        raise ValueError("RAM_BLOCK: Firewalls with active TLS Inspection cannot be shared cross-account via AWS RAM.")
    if set(owner_az_ids) != set(consumer_az_ids):
        raise ValueError(f"AZ_BLOCK: Cross-account AZ IDs must align exactly ({owner_az_ids} != {consumer_az_ids}).")
    return {"tgw_appliance_mode": True, "aligned_az_ids": sorted(owner_az_ids)}

def cleanup_resources(tgw_attachment_id=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not tgw_attachment_id:
        return {"cleanup": "NO_TGW_ATTACHMENT_SPECIFIED"}
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=tgw_attachment_id)
        return {"cleanup": "TGW_ATTACHMENT_DELETED", "attachment": tgw_attachment_id}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
