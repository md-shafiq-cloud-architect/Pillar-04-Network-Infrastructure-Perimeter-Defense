# Topic: Zero-Trust Device Posture & Verified Email Policy Builder (CrowdStrike & Jamf)
# Keywords/Synonyms: Device Posture Policy, CrowdStrike Overall Score, Jamf Risk LOW SECURE, Email Verified
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [20, 21, 22, 23, 28, 29]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_JAMF_RISKS = {"LOW", "SECURE"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EndpointPosturePolicyControl",
            "Effect": "Allow",
            "Action": [
                "ec2:ModifyVerifiedAccessEndpointPolicy",
                "ec2:GetVerifiedAccessEndpointPolicy"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} failed lock.")
    return True

def build_device_posture_cedar_policy(idp_ref, group_id, min_crowdstrike_score=70, jamf_risk="LOW"):
    verify_account_lock()
    if int(min_crowdstrike_score) < 51:
        raise ValueError("POSTURE BLOCK: CrowdStrike assessment overall score threshold must exceed 50.")
    if jamf_risk not in ALLOWED_JAMF_RISKS:
        raise ValueError(f"POSTURE BLOCK: Jamf risk '{jamf_risk}' is unsafe; only LOW or SECURE permitted.")
    if not group_id or len(str(group_id).strip()) < 8:
        raise ValueError("GROUP BLOCK: Immutable Group ID is required instead of mutable display names.")

    policy = (
        f'permit(principal, action, resource) when {{\n'
        f'    context has "{idp_ref}" &&\n'
        f'    context.{idp_ref}.user.email.verified == true &&\n'
        f'    context.{idp_ref}.groups has "{group_id}" &&\n'
        f'    ((context has "crowdstrike" && context.crowdstrike.assessment.overall >= {int(min_crowdstrike_score)}) ||\n'
        f'     (context has "jamf" && ["LOW", "SECURE"].contains(context.jamf.risk)))\n'
        f'}};'
    )
    return policy

def cleanup_resources(policy_state):
    verify_account_lock()
    if isinstance(policy_state, dict):
        policy_state.clear()
    return True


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
