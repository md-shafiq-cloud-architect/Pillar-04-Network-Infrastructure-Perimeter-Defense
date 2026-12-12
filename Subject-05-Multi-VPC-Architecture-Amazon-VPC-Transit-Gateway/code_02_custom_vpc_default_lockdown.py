# Topic: Hardened Nondefault VPC Provisioner & Default VPC Lockdown
# Keywords/Synonyms: CreateVpc, DefaultVpcAudit, DnsHostnames, DnsSupport, NondefaultVPC
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [5, 6, 9, 10]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:CreateVpc", "ec2:ModifyVpcAttribute", "ec2:DescribeVpcs", "ec2:DeleteVpc"],
            "Resource": "*"
        },
        {
            "Effect": "Deny",
            "Action": "ec2:CreateDefaultVpc",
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

def create_hardened_vpc(cidr_block="10.10.0.0/16", name="prod-core-vpc", ec2_client=None):
    verify_account_lock()
    prefix = int(cidr_block.split("/")[-1])
    if not (16 <= prefix <= 28):
        raise ValueError("VPC IPv4 CIDR mask must be between /16 and /28")
    if cidr_block.startswith("172.17."):
        raise ValueError("Avoid 172.17.0.0/16 due to Docker bridge conflict")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        vpc = client.create_vpc(CidrBlock=cidr_block, InstanceTenancy="default")["Vpc"]
        vpc_id = vpc["VpcId"]
        client.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
        client.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
        client.create_tags(Resources=[vpc_id], Tags=[{"Key": "Name", "Value": name}])
        return vpc_id
    except ClientError as exc:
        raise RuntimeError(f"Hardened VPC creation failed: {exc}") from exc

def cleanup_resources(vpc_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if vpc_id:
        try:
            client.delete_vpc(VpcId=vpc_id)
        except ClientError:
            pass
    return {"status": "cleaned", "vpc_id": vpc_id}
