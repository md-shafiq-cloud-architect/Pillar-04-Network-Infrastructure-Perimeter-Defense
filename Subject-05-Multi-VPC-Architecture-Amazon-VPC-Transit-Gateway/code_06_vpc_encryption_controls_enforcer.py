# Topic: VPC Encryption Controls Monitor/Enforce Mode & Exclusion Audit
# Keywords/Synonyms: CreateVpcEncryptionControl, EnforceEncryption, NitroHardwareEncryption
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [30, 31]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:CreateVpcEncryptionControl", "ec2:ModifyVpcEncryptionControl", "ec2:DeleteVpcEncryptionControl"],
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

def enforce_vpc_in_transit_encryption(vpc_id, mode="enforce", ec2_client=None):
    verify_account_lock()
    if not vpc_id or not vpc_id.startswith("vpc-"):
        raise ValueError("Valid VPC ID is required for VPC Encryption Controls")
    if mode not in ("monitor", "enforce"):
        raise ValueError("Mode must be monitor or enforce")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        ctrl = client.create_vpc_encryption_control(VpcId=vpc_id)["VpcEncryptionControl"]
        ctrl_id = ctrl["VpcEncryptionControlId"]
        client.modify_vpc_encryption_control(VpcEncryptionControlId=ctrl_id, Mode=mode)
        return ctrl_id
    except ClientError as exc:
        raise RuntimeError(f"VPC encryption control failed: {exc}") from exc

def cleanup_resources(control_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if control_id:
        try:
            client.delete_vpc_encryption_control(VpcEncryptionControlId=control_id)
        except ClientError:
            pass
    return {"status": "cleaned", "control_id": control_id}
