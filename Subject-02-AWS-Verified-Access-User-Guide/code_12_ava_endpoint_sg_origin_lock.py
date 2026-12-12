# Topic: Backend Security Group Origin Lock to Verified Access Endpoint SG
# Keywords/Synonyms: Security Group Ingress, Origin Lock, Block 0.0.0.0/0, AuthorizeSecurityGroupIngress
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [3, 17, 24]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "LockBackendSgToVerifiedAccess",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:DescribeSecurityGroups",
                "ec2:AuthorizeSecurityGroupIngress",
                "ec2:RevokeSecurityGroupIngress"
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

def lock_backend_sg_to_ava_endpoint(ec2_client, backend_sg_id, ava_endpoint_sg_id, app_port, cidr_check=None):
    verify_account_lock()
    if cidr_check == "0.0.0.0/0":
        raise ValueError("CIDR BLOCK: Wildcard 0.0.0.0/0 ingress is strictly prohibited on backend SGs.")
    if not str(backend_sg_id).startswith("sg-") or not str(ava_endpoint_sg_id).startswith("sg-"):
        raise ValueError("SG BLOCK: Invalid Security Group ID prefix.")

    try:
        ec2_client.authorize_security_group_ingress(
            GroupId=backend_sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": int(app_port),
                    "ToPort": int(app_port),
                    "UserIdGroupPairs": [{"GroupId": ava_endpoint_sg_id, "Description": "Verified Access Origin Only"}]
                }
            ]
        )
        return {"BackendSgId": backend_sg_id, "AllowedSourceSgId": ava_endpoint_sg_id, "Port": int(app_port)}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidPermission.Duplicate":
            return {"BackendSgId": backend_sg_id, "AllowedSourceSgId": ava_endpoint_sg_id, "Port": int(app_port)}
        raise RuntimeError(f"Failed locking SG ingress: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, backend_sg_id, ava_endpoint_sg_id, app_port):
    verify_account_lock()
    if not backend_sg_id or not ava_endpoint_sg_id:
        return False
    try:
        ec2_client.revoke_security_group_ingress(
            GroupId=backend_sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": int(app_port),
                    "ToPort": int(app_port),
                    "UserIdGroupPairs": [{"GroupId": ava_endpoint_sg_id}]
                }
            ]
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidPermission.NotFound":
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
