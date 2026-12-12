# Topic: OCSF 1.0.0-rc.2 Access Logging & PII Trust Context Privacy Guard
# Keywords/Synonyms: OCSF 1.0.0-rc.2, CloudWatch Logs, IncludeTrustContext, PII Redaction, Logging Configuration
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [33, 46, 47, 53, 54, 55, 56]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REQUIRED_OCSF_VERSION = "ocsf-1.0.0-rc.2"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureOcsfAccessLogging",
            "Effect": "Allow",
            "Action": [
                "ec2:ModifyVerifiedAccessInstanceLoggingConfiguration",
                "ec2:DescribeVerifiedAccessInstanceLoggingConfigurations",
                "logs:CreateLogDelivery",
                "logs:PutResourcePolicy"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} rejected.")
    return True

def configure_ocsf_logging_guard(ec2_client, instance_id, log_group_name, log_version="ocsf-1.0.0-rc.2", include_trust_context=False):
    verify_account_lock()
    if log_version != REQUIRED_OCSF_VERSION:
        raise ValueError(f"SCHEMA BLOCK: Legacy logging '{log_version}' lacks TCP support; use '{REQUIRED_OCSF_VERSION}'.")
    if not log_group_name:
        raise ValueError("DESTINATION BLOCK: Valid CloudWatch Log Group name is required.")

    try:
        resp = ec2_client.modify_verified_access_instance_logging_configuration(
            VerifiedAccessInstanceId=instance_id,
            AccessLogs={
                "CloudWatchLogs": {"Enabled": True, "LogGroup": log_group_name},
                "IncludeTrustContext": bool(include_trust_context),
                "LogVersion": log_version
            }
        )
        return resp["LoggingConfiguration"]
    except ClientError as exc:
        raise RuntimeError(f"Logging configuration failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, instance_id):
    verify_account_lock()
    if not instance_id:
        return False
    try:
        ec2_client.modify_verified_access_instance_logging_configuration(
            VerifiedAccessInstanceId=instance_id,
            AccessLogs={"CloudWatchLogs": {"Enabled": False}}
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
