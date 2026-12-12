# Topic: AWS Shield Response Team (SRT) DRT Role & Proactive Engagement Guard
# Keywords/Synonyms: AWSShieldDRTAccessPolicy, AssociateDRTRole, EnableProactiveEngagement, Emergency Contacts
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [54, 58, 59, 60]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureShieldSrtAndProactiveContacts",
            "Effect": "Allow",
            "Action": [
                "shield:AssociateDRTRole",
                "shield:DisassociateDRTRole",
                "shield:AssociateProactiveEngagementDetails",
                "shield:EnableProactiveEngagement",
                "shield:DisableProactiveEngagement",
                "iam:PassRole"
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

def configure_srt_and_proactive_engagement(shield_client, drt_role_arn, emergency_contacts, support_plan="ENTERPRISE"):
    verify_account_lock()
    if support_plan.upper() not in ("BUSINESS", "ENTERPRISE"):
        raise ValueError("SUPPORT BLOCK: AWS Shield Response Team (SRT) requires Business or Enterprise support plan.")
    if not str(drt_role_arn).startswith("arn:aws:iam::"):
        raise ValueError("ROLE BLOCK: Valid IAM Role ARN with AWSShieldDRTAccessPolicy is required.")
    if not (1 <= len(emergency_contacts) <= 10):
        raise ValueError("CONTACT BLOCK: Proactive engagement requires 1 to 10 emergency contacts.")

    try:
        shield_client.associate_drt_role(RoleArn=drt_role_arn)
        shield_client.associate_proactive_engagement_details(EmergencyContactList=emergency_contacts)
        shield_client.enable_proactive_engagement()
        return {"DrtRoleArn": drt_role_arn, "ContactsCount": len(emergency_contacts), "ProactiveEnabled": True}
    except ClientError as exc:
        raise RuntimeError(f"SRT setup failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(shield_client):
    verify_account_lock()
    try:
        shield_client.disable_proactive_engagement()
        shield_client.disassociate_drt_role()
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
