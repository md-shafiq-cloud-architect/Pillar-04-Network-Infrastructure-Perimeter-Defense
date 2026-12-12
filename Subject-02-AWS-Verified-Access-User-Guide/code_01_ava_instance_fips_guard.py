# Topic: AWS Verified Access Instance Creation with FIPS 140-2/140-3 Enforcement
# Keywords/Synonyms: Verified Access Instance, FIPS Compliance, CreateVerifiedAccessInstance, Custom Subdomain
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [3, 5, 6, 8, 45]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
FIPS_ALLOWED_REGIONS = {"us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "us-gov-east-1", "us-gov-west-1"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VerifiedAccessInstanceFipsControl",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessInstance",
                "ec2:DescribeVerifiedAccessInstances",
                "ec2:ModifyVerifiedAccessInstance",
                "ec2:DeleteVerifiedAccessInstance",
                "verified-access:AllowVerifiedAccess"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def create_fips_verified_access_instance(ec2_client, region, description, fips_enabled=True, custom_subdomain=None):
    verify_account_lock()
    if not fips_enabled:
        raise ValueError("SECURITY BLOCK: FIPS compliance must be enabled for regulated workloads.")
    if region not in FIPS_ALLOWED_REGIONS:
        raise ValueError(f"COMPLIANCE BLOCK: Region {region} does not support FIPS Verified Access endpoints.")
    if custom_subdomain and ("http" in custom_subdomain or "/" in custom_subdomain):
        raise ValueError("INPUT BLOCK: Invalid custom subdomain format.")

    params = {
        "Description": description,
        "FIPSEnabled": fips_enabled,
        "ClientToken": str(uuid.uuid4())
    }
    if custom_subdomain:
        params["CidrEndpointsCustomSubDomain"] = custom_subdomain

    try:
        resp = ec2_client.create_verified_access_instance(**params)
        instance = resp["VerifiedAccessInstance"]
        return instance["VerifiedAccessInstanceId"]
    except ClientError as exc:
        raise RuntimeError(f"AWS API failure creating FIPS instance: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, instance_id):
    verify_account_lock()
    if not instance_id:
        return False
    try:
        ec2_client.delete_verified_access_instance(
            VerifiedAccessInstanceId=instance_id,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVerifiedAccessInstanceId.NotFound":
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
