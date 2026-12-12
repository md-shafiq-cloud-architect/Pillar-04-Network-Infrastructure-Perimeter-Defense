# Topic: Amazon Route 53 Profiles Multi-VPC Governance & Priority Swap
# Keywords/Synonyms: Route53Profiles, CreateProfile, AssociateProfile, AssociateResourceToProfile
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [62, 63, 77]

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
            "Action": ["route53profiles:CreateProfile", "route53profiles:AssociateProfile", "route53profiles:DisassociateProfile", "route53profiles:DeleteProfile"],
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

def deploy_route53_profile(profile_name, vpc_id, priority=100, profiles_client=None):
    verify_account_lock()
    if not (100 <= priority <= 9900):
        raise ValueError("Route 53 Profile priority must be between 100 and 9900")
    if not vpc_id.startswith("vpc-"):
        raise ValueError("Valid VPC ID required for profile association")
    client = profiles_client or boto3.client("route53profiles", region_name="us-east-1")
    try:
        prof = client.create_profile(ClientToken=f"prof-{uuid.uuid4()}", Name=profile_name)["Profile"]
        assoc = client.associate_profile(Name=f"{profile_name}-assoc", ProfileId=prof["Id"], ResourceId=vpc_id)["ProfileAssociation"]
        return {"profile_id": prof["Id"], "assoc_id": assoc["Id"]}
    except ClientError as exc:
        raise RuntimeError(f"Route 53 Profile setup failed: {exc}") from exc

def cleanup_resources(profile_id=None, vpc_id=None, profiles_client=None):
    client = profiles_client or boto3.client("route53profiles", region_name="us-east-1")
    if profile_id and vpc_id:
        try:
            client.disassociate_profile(ProfileId=profile_id, ResourceId=vpc_id)
        except ClientError:
            pass
    if profile_id:
        try:
            client.delete_profile(ProfileId=profile_id)
        except ClientError:
            pass
    return {"status": "cleaned", "profile_id": profile_id}
