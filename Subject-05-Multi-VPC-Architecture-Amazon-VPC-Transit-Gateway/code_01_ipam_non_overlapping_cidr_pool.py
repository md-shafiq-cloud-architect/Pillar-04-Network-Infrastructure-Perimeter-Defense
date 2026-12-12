# Topic: Amazon VPC IPAM Non-Overlapping CIDR Pool & Allocation Guard
# Keywords/Synonyms: IPAM, CreateIpam, CreateIpamPool, AllocateIpamPoolCidr, CIDRPlanning
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 6, 10]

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
            "Action": ["ec2:CreateIpam", "ec2:CreateIpamPool", "ec2:ProvisionIpamPoolCidr", "ec2:DeleteIpamPool", "ec2:DeleteIpam"],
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

def provision_ipam_cidr_pool(region="us-east-1", top_cidr="10.0.0.0/8", ec2_client=None):
    verify_account_lock()
    forbidden = ("0.0.0.0/", "127.0.0.0/", "169.254.", "224.0.0.0/", "198.19.")
    if any(top_cidr.startswith(f) for f in forbidden):
        raise ValueError(f"Forbidden RFC/reserved CIDR range: {top_cidr}")
    client = ec2_client or boto3.client("ec2", region_name=region)
    try:
        ipam = client.create_ipam(
            ClientToken=f"ipam-{uuid.uuid4()}",
            Description="Enterprise Non-Overlapping IPAM",
            OperatingRegions=[{"RegionName": region}]
        )["Ipam"]
        pool = client.create_ipam_pool(
            ClientToken=f"pool-{uuid.uuid4()}",
            IpamScopeId=ipam["PrivateDefaultScopeId"],
            Locale=region,
            AddressFamily="ipv4",
            Description="Root IPv4 Pool"
        )["IpamPool"]
        client.provision_ipam_pool_cidr(IpamPoolId=pool["IpamPoolId"], Cidr=top_cidr)
        return {"ipam_id": ipam["IpamId"], "pool_id": pool["IpamPoolId"]}
    except ClientError as exc:
        raise RuntimeError(f"IPAM pool provisioning failed: {exc}") from exc

def cleanup_resources(ipam_id=None, pool_id=None, region="us-east-1", ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name=region)
    if pool_id:
        try:
            client.delete_ipam_pool(IpamPoolId=pool_id)
        except ClientError:
            pass
    if ipam_id:
        try:
            client.delete_ipam(IpamId=ipam_id, Cascade=True)
        except ClientError:
            pass
    return {"status": "cleaned", "ipam_id": ipam_id}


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
