# Topic: IP-Based CIDR Collection & Geolocation Default Fallback Router
# Keywords/Synonyms: CreateCidrCollection, ChangeCidrCollection, IPBasedRouting, Geolocation
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [25, 26, 31]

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
            "Action": ["route53:CreateCidrCollection", "route53:ChangeCidrCollection", "route53:DeleteCidrCollection"],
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

def deploy_ip_cidr_collection(collection_name, location_name, cidr_blocks, r53_client=None):
    verify_account_lock()
    if len(location_name) > 16:
        raise ValueError("CIDR location name must be 16 characters or fewer")
    if any(b == "0.0.0.0/0" for b in cidr_blocks):
        raise ValueError("Explicit 0.0.0.0/0 is forbidden; Route 53 uses automatic fallback")
    client = r53_client or boto3.client("route53")
    try:
        col = client.create_cidr_collection(Name=collection_name, CallerReference=f"cidr-{uuid.uuid4()}")["Collection"]
        client.change_cidr_collection(
            Id=col["Id"],
            Changes=[{"LocationName": location_name, "Action": "PUT", "CidrList": cidr_blocks}]
        )
        return col["Id"]
    except ClientError as exc:
        raise RuntimeError(f"CIDR collection failed: {exc}") from exc

def cleanup_resources(collection_id=None, location_name=None, cidr_blocks=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if collection_id:
        try:
            if location_name and cidr_blocks:
                client.change_cidr_collection(
                    Id=collection_id,
                    Changes=[{"LocationName": location_name, "Action": "DELETE_IF_EXISTS", "CidrList": cidr_blocks}]
                )
            client.delete_cidr_collection(Id=collection_id)
        except ClientError:
            pass
    return {"status": "cleaned", "collection_id": collection_id}
