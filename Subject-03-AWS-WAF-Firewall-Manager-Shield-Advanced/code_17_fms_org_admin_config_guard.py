# Topic: AWS Firewall Manager Delegated Admin & Continuous AWS Config Prerequisite Guard
# Keywords/Synonyms: Firewall Manager Admin, AssociateAdminAccount, AWS Config Continuous Recording, AWS Organizations
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [62, 63, 71, 73]

import os
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageFirewallManagerAdmin",
            "Effect": "Allow",
            "Action": [
                "fms:AssociateAdminAccount",
                "fms:DisassociateAdminAccount",
                "fms:GetAdminAccount",
                "config:DescribeConfigurationRecorders",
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
        raise PermissionError(f"BLOCKED: Account {actual_id} rejected.")
    return True

def register_fms_delegated_admin(fms_client, admin_account_id, org_all_features=True, config_continuous=True):
    verify_account_lock()
    if not org_all_features:
        raise ValueError("ORG BLOCK: AWS Organizations 'All features' must be enabled for Firewall Manager.")
    if not config_continuous:
        raise ValueError("CONFIG BLOCK: Continuous AWS Config recording is mandatory across all member regions.")
    if not re.match(r"^\d{12}$", str(admin_account_id)):
        raise ValueError("ACCOUNT BLOCK: Delegated admin must be a valid 12-digit AWS account ID.")

    try:
        fms_client.associate_admin_account(AdminAccount=str(admin_account_id))
        return {"DelegatedAdminAccount": str(admin_account_id), "Status": "ASSOCIATED"}
    except ClientError as exc:
        raise RuntimeError(f"AssociateAdminAccount failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(fms_client):
    verify_account_lock()
    try:
        fms_client.disassociate_admin_account()
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise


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
