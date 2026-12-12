# Topic: Private & Regional NAT Gateway for Overlapping CIDRs & Multi-AZ HA
# Keywords/Synonyms: CreateNatGateway, PrivateNAT, RegionalNAT, OverlappingCIDR
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 18, 19, 20]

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
            "Action": ["ec2:CreateNatGateway", "ec2:DescribeNatGateways", "ec2:DeleteNatGateway"],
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

def provision_private_nat_gateway(subnet_id, secondary_private_ips=None, ec2_client=None):
    verify_account_lock()
    secondary_private_ips = secondary_private_ips or []
    if len(secondary_private_ips) > 7:
        raise ValueError("Zonal NAT Gateway supports maximum 1 primary + 7 secondary IPs (8 total)")
    if not subnet_id.startswith("subnet-"):
        raise ValueError("Valid routable subnet ID required for Private NAT Gateway")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        kwargs = {
            "ClientToken": f"nat-{uuid.uuid4()}",
            "ConnectivityType": "private",
            "SubnetId": subnet_id
        }
        if secondary_private_ips:
            kwargs["SecondaryPrivateIpAddresses"] = secondary_private_ips
        resp = client.create_nat_gateway(**kwargs)
        return resp["NatGateway"]["NatGatewayId"]
    except ClientError as exc:
        raise RuntimeError(f"Private NAT Gateway creation failed: {exc}") from exc

def cleanup_resources(nat_gateway_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if nat_gateway_id:
        try:
            client.delete_nat_gateway(NatGatewayId=nat_gateway_id)
        except ClientError:
            pass
    return {"status": "cleaned", "nat_gateway_id": nat_gateway_id}
