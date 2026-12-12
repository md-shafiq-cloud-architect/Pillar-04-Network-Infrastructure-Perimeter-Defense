# Topic: Customer-Managed Prefix List & Security Group Rule Weight Guard
# Keywords/Synonyms: CreateManagedPrefixList, MaxEntries, PrefixListQuota, CIDRConsolidation
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [6, 7, 14, 33]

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
            "Action": ["ec2:CreateManagedPrefixList", "ec2:ModifyManagedPrefixList", "ec2:DeleteManagedPrefixList"],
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

def create_guarded_prefix_list(name, cidrs, max_entries=50, ec2_client=None):
    verify_account_lock()
    if not (1 <= max_entries <= 1000):
        raise ValueError("MaxEntries must be between 1 and 1000")
    if max_entries > 60:
        raise ValueError("MaxEntries > 60 exceeds default Security Group rule quota")
    if any(c == "0.0.0.0/0" for c in cidrs):
        raise ValueError("Open 0.0.0.0/0 CIDR is disallowed in curated prefix lists")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        entries = [{"Cidr": c, "Description": "Approved corporate CIDR"} for c in cidrs]
        resp = client.create_managed_prefix_list(
            ClientToken=f"pl-{uuid.uuid4()}",
            PrefixListName=name,
            Entries=entries,
            MaxEntries=max_entries,
            AddressFamily="IPv4"
        )
        return resp["PrefixList"]["PrefixListId"]
    except ClientError as exc:
        raise RuntimeError(f"Prefix list creation failed: {exc}") from exc

def cleanup_resources(prefix_list_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if prefix_list_id:
        try:
            client.delete_managed_prefix_list(PrefixListId=prefix_list_id)
        except ClientError:
            pass
    return {"status": "cleaned", "prefix_list_id": prefix_list_id}
