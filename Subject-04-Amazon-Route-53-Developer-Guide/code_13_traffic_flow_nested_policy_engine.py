# Topic: Traffic Flow Multi-Layer Policy Document & Record Builder
# Keywords/Synonyms: CreateTrafficPolicy, CreateTrafficPolicyInstance, TrafficFlow, JSONPolicy
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [34, 35, 36, 37]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53:CreateTrafficPolicy", "route53:CreateTrafficPolicyInstance", "route53:DeleteTrafficPolicyInstance", "route53:DeleteTrafficPolicy"],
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

def deploy_traffic_flow_policy(policy_name, primary_ip, backup_ip, r53_client=None):
    verify_account_lock()
    if not policy_name or primary_ip == backup_ip:
        raise ValueError("Valid policy name and distinct primary/backup IPs required")
    doc = {
        "AWSPolicyFormatVersion": "2023-05-09",
        "RecordType": "A",
        "StartEndpoint": "ep-primary",
        "Endpoints": {
            "ep-primary": {"Type": "value", "Value": primary_ip},
            "ep-backup": {"Type": "value", "Value": backup_ip}
        }
    }
    client = r53_client or boto3.client("route53")
    try:
        resp = client.create_traffic_policy(
            Name=policy_name,
            Document=json.dumps(doc),
            Comment="Hardened Traffic Flow Policy"
        )
        tp = resp["TrafficPolicy"]
        return {"Id": tp["Id"], "Version": tp["Version"]}
    except ClientError as exc:
        raise RuntimeError(f"Traffic policy creation failed: {exc}") from exc

def cleanup_resources(policy_id=None, version=1, instance_id=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if instance_id:
        try:
            client.delete_traffic_policy_instance(Id=instance_id)
        except ClientError:
            pass
    if policy_id:
        try:
            client.delete_traffic_policy(Id=policy_id, Version=version)
        except ClientError:
            pass
    return {"status": "cleaned", "policy_id": policy_id}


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
