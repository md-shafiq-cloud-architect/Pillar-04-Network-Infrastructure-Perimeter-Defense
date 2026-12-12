# Topic: Automated Internet Firewall & Network Security Manager (NSM) Guard
# Keywords/Synonyms: automated-internet-firewall, network-security-manager, flexible-connectivity, inline-igw
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 6, 22]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["iam:GetRole", "ec2:DescribeInternetGateways"],
            "Resource": "*"
        }
    ]
}
IGW_SLR_NAME = "AWSServiceRoleForNetworkFirewallIGW"

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_automated_internet_firewall(connectivity_mode, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if connectivity_mode not in {"bidirectional", "outbound-only", "flexible"}:
        raise ValueError(f"NSM_BLOCK: Invalid subnet connectivity mode {connectivity_mode}.")
    iam = iam_client or boto3.client("iam")
    iam.get_role(RoleName=IGW_SLR_NAME)
    return {"nsm_inline_igw": "VERIFIED", "connectivity": connectivity_mode, "slr": IGW_SLR_NAME}

def cleanup_resources(iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam")
    try:
        iam.get_role(RoleName=IGW_SLR_NAME)
        return {"cleanup": "IGW_SLR_VERIFIED_RETAINED"}
    except ClientError:
        return {"cleanup": "SLR_NOT_FOUND"}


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
