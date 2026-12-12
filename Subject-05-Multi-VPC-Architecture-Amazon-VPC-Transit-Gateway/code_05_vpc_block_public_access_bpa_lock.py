# Topic: VPC Block Public Access (BPA) Bidirectional Lockdown & Exclusion Guard
# Keywords/Synonyms: ModifyVpcBlockPublicAccessOptions, BlockBidirectional, BPAExclusion
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [32, 35, 36, 37]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:ModifyVpcBlockPublicAccessOptions", "ec2:DescribeVpcBlockPublicAccessOptions", "ec2:CreateVpcBlockPublicAccessExclusion", "ec2:DeleteVpcBlockPublicAccessExclusion"],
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

def enforce_vpc_bpa_lockdown(mode="block-bidirectional", vpc_id=None, ec2_client=None):
    verify_account_lock()
    if mode not in ("block-bidirectional", "block-ingress"):
        raise ValueError("BPA mode must be block-bidirectional or block-ingress")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        opts = client.modify_vpc_block_public_access_options(InternetGatewayBlockMode=mode)
        excl_id = None
        if vpc_id:
            excl = client.create_vpc_block_public_access_exclusion(
                VpcId=vpc_id,
                InternetGatewayExclusionMode="allow-egress"
            )
            excl_id = excl["VpcBlockPublicAccessExclusion"]["ExclusionId"]
        return {"mode": opts["VpcBlockPublicAccessOptions"]["InternetGatewayBlockMode"], "exclusion_id": excl_id}
    except ClientError as exc:
        raise RuntimeError(f"VPC BPA enforcement failed: {exc}") from exc

def cleanup_resources(exclusion_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if exclusion_id:
        try:
            client.delete_vpc_block_public_access_exclusion(ExclusionId=exclusion_id)
        except ClientError:
            pass
    return {"status": "cleaned", "exclusion_id": exclusion_id}
