# Topic: Automated Internet Firewall & Network Security Manager (NSM) Guard
# Keywords/Synonyms: automated-internet-firewall, network-security-manager, flexible-connectivity, inline-igw
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 6, 22]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["iam:GetRole", "ec2:DescribeInternetGateways"],
            "Resource": "*"
        }
    ]
}
IGW_SLR_NAME = "AWSServiceRoleForNetworkFirewallIGW"

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_automated_internet_firewall(connectivity_mode, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if connectivity_mode not in {"bidirectional", "outbound-only", "flexible"}:
        raise ValueError(f"NSM_BLOCK: Invalid subnet connectivity mode {connectivity_mode}.")
    iam = iam_client or boto3.client("iam")
    iam.get_role(RoleName=IGW_SLR_NAME)
    return {"nsm_inline_igw": "VERIFIED", "connectivity": connectivity_mode, "slr": IGW_SLR_NAME}

def cleanup_resources(iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam")
    try:
        iam.get_role(RoleName=IGW_SLR_NAME)
        return {"cleanup": "IGW_SLR_VERIFIED_RETAINED"}
    except ClientError:
        return {"cleanup": "SLR_NOT_FOUND"}
