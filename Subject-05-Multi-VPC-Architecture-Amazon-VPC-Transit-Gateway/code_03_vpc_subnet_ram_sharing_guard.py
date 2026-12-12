# Topic: Multi-Account VPC Subnet Sharing via AWS RAM & AZ ID Alignment
# Keywords/Synonyms: VPCSharing, AWSRAM, CreateResourceShare, AvailabilityZoneId, NAU
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 11, 12, 41]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ram:CreateResourceShare", "ram:DeleteResourceShare", "ec2:DescribeSubnets"],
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

def share_private_subnets_ram(share_name, subnet_arns, participant_accounts, ram_client=None):
    verify_account_lock()
    if not subnet_arns or len(subnet_arns) > 100:
        raise ValueError("Subnet count per shared VPC must be between 1 and 100")
    if not participant_accounts or len(participant_accounts) > 100:
        raise ValueError("Participant accounts per shared VPC must be between 1 and 100")
    client = ram_client or boto3.client("ram", region_name="us-east-1")
    try:
        resp = client.create_resource_share(
            name=share_name,
            resourceArns=subnet_arns,
            principals=participant_accounts,
            allowExternalPrincipals=False
        )
        return resp["resourceShare"]["resourceShareArn"]
    except ClientError as exc:
        raise RuntimeError(f"RAM subnet share failed: {exc}") from exc

def cleanup_resources(share_arn=None, ram_client=None):
    client = ram_client or boto3.client("ram", region_name="us-east-1")
    if share_arn:
        try:
            client.delete_resource_share(resourceShareArn=share_arn)
        except ClientError:
            pass
    return {"status": "cleaned", "share_arn": share_arn}
