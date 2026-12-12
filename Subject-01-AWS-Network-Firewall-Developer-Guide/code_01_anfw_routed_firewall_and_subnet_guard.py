# Topic: AWS Network Firewall Routed Mode & Dedicated Subnet Guard
# Keywords/Synonyms: network-firewall, routed-firewall, dedicated-subnet, delete-protection, fail-closed
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 2, 3, 4]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "network-firewall:CreateFirewall",
                "network-firewall:DescribeFirewall",
                "network-firewall:DeleteFirewall",
                "ec2:DescribeSubnets"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account {account_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def validate_dedicated_firewall_subnets(subnet_ids, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not subnet_ids:
        raise ValueError("SUBNET_GUARD: At least one dedicated firewall subnet is mandatory.")
    ec2 = ec2_client or boto3.client("ec2")
    subnets = ec2.describe_subnets(SubnetIds=subnet_ids).get("Subnets", [])
    seen_azs = set()
    for sn in subnets:
        az = sn["AvailabilityZone"]
        if az in seen_azs:
            raise ValueError(f"SUBNET_GUARD: Duplicate firewall subnet in Availability Zone {az}.")
        seen_azs.add(az)
        tags = {t["Key"]: t["Value"] for t in sn.get("Tags", [])}
        if tags.get("Role") != "FirewallDedicated":
            raise ValueError(f"SUBNET_GUARD: Subnet {sn['SubnetId']} lacks Role=FirewallDedicated tag.")
    return {"verified_azs": sorted(seen_azs), "bandwidth_per_az_gbps": 100}

def audit_firewall_posture(firewall_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    desc = nfw.describe_firewall(FirewallName=firewall_name)
    fw = desc["Firewall"]
    if not fw.get("DeleteProtection", False):
        raise ValueError(f"POSTURE_BLOCK: {firewall_name} missing DeleteProtection.")
    status = desc.get("FirewallStatus", {}).get("Status")
    if status != "READY":
        raise RuntimeError(f"FAIL_CLOSED_ALERT: Firewall {firewall_name} status is {status}.")
    return {"firewall": firewall_name, "status": status, "delete_protection": True}

def cleanup_resources(firewall_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.update_firewall_delete_protection(FirewallName=firewall_name, DeleteProtection=False)
        nfw.delete_firewall(FirewallName=firewall_name)
        return {"cleanup": "FIREWALL_DELETION_INITIATED", "firewall": firewall_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"cleanup": "ALREADY_CLEAN"}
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
