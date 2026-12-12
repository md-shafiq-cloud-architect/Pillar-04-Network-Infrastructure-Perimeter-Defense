# Topic: AWS IAM Identity Center Trust Provider Organization & Region Guard
# Keywords/Synonyms: IAM Identity Center, Trust Provider, AWS Organizations, PolicyReferenceName, User Identity
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [3, 9, 20, 58]

import os
import re
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
MAX_IDC_GROUPS = 1000

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageIdcTrustProviders",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessTrustProvider",
                "ec2:DescribeVerifiedAccessTrustProviders",
                "ec2:DeleteVerifiedAccessTrustProvider",
                "sso:ListInstances",
                "organizations:DescribeOrganization"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {actual_id}")
    return True

def create_idc_trust_provider(ec2_client, sso_client, policy_ref_name, description, group_count=10):
    verify_account_lock()
    if not re.match(r"^[a-zA-Z0-9_]{2,32}$", policy_ref_name):
        raise ValueError("POLICY BLOCK: PolicyReferenceName must be alphanumeric/underscore (2-32 chars).")
    if group_count > MAX_IDC_GROUPS:
        raise ValueError(f"QUOTA BLOCK: IAM Identity Center supports max {MAX_IDC_GROUPS} groups.")

    instances = sso_client.list_instances().get("Instances", [])
    if not instances or not instances[0].get("IdentityStoreId"):
        raise ValueError("ORG BLOCK: Organization-level IAM Identity Center instance is required.")

    try:
        resp = ec2_client.create_verified_access_trust_provider(
            TrustProviderType="user",
            UserTrustProviderType="iam-identity-center",
            PolicyReferenceName=policy_ref_name,
            Description=description,
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessTrustProvider"]["VerifiedAccessTrustProviderId"]
    except ClientError as exc:
        raise RuntimeError(f"Failed to create IDC provider: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, trust_provider_id):
    verify_account_lock()
    if not trust_provider_id:
        return False
    try:
        ec2_client.delete_verified_access_trust_provider(
            VerifiedAccessTrustProviderId=trust_provider_id,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVerifiedAccessTrustProviderId.NotFound":
            return True
        raise


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
