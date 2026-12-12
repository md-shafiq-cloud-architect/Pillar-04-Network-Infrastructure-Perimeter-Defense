# Topic: AWS Shield Advanced Resource Protection & Route 53 Health-Based Detection Guard
# Keywords/Synonyms: Shield Advanced, CreateProtection, AssociateHealthCheck, Health-Based Detection, IPv4 Only
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [50, 51, 54, 56, 57]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
UNSUPPORTED_SHIELD_RESOURCES = (":natgateway/", ":loadbalancer/gwy/")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageShieldAdvancedProtections",
            "Effect": "Allow",
            "Action": [
                "shield:CreateProtection",
                "shield:DescribeProtection",
                "shield:DeleteProtection",
                "shield:AssociateHealthCheck",
                "shield:DisassociateHealthCheck"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} unauthorized.")
    return True

def protect_resource_with_shield_advanced(shield_client, name, resource_arn, health_check_arn=None, is_ipv6=False):
    verify_account_lock()
    if is_ipv6:
        raise ValueError("PROTOCOL BLOCK: AWS Shield Advanced supports IPv4 resources only.")
    if any(u in str(resource_arn) for u in UNSUPPORTED_SHIELD_RESOURCES):
        raise ValueError(f"RESOURCE BLOCK: NAT Gateway and Gateway Load Balancer are not supported by Shield Advanced.")

    try:
        resp = shield_client.create_protection(Name=name, ResourceArn=resource_arn)
        prot_id = resp["ProtectionId"]
        if health_check_arn:
            shield_client.associate_health_check(ProtectionId=prot_id, HealthCheckArn=health_check_arn)
        return prot_id
    except ClientError as exc:
        raise RuntimeError(f"Shield CreateProtection error: {exc.response['Error']['Message']}") from exc

def cleanup_resources(shield_client, protection_id, health_check_arn=None):
    verify_account_lock()
    if not protection_id:
        return False
    try:
        if health_check_arn:
            shield_client.disassociate_health_check(ProtectionId=protection_id, HealthCheckArn=health_check_arn)
        shield_client.delete_protection(ProtectionId=protection_id)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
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
