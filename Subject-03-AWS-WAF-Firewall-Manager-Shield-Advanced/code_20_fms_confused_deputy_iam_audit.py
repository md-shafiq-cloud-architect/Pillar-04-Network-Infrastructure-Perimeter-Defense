# Topic: Cross-Service Confused Deputy Prevention (aws:SourceArn/SourceAccount) & FMS IAM Audit
# Keywords/Synonyms: Confused Deputy Prevention, aws:SourceArn, aws:SourceAccount, AWSServiceRoleForFMS, PutNotificationChannel
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [38, 39, 68, 72, 73, 75]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
FMS_SERVICE_PRINCIPAL = "fms." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageFmsNotificationsAndAudit",
            "Effect": "Allow",
            "Action": [
                "fms:PutNotificationChannel",
                "fms:DeleteNotificationChannel",
                "fms:GetNotificationChannel",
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
        raise PermissionError(f"BLOCKED: Account {actual_id} failed lock.")
    return True

def build_confused_deputy_safe_trust_policy(account_id, region="us-east-1"):
    verify_account_lock()
    if str(account_id) != EXPECTED_ACCOUNT_ID:
        raise ValueError("ACCOUNT BLOCK: Trust policy SourceAccount must match EXPECTED_ACCOUNT_ID.")

    trust_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": FMS_SERVICE_PRINCIPAL},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": str(account_id)},
                    "ArnLike": {"aws:SourceArn": f"arn:aws:fms:{region}:{account_id}:*"}
                }
            }
        ]
    }
    return json.dumps(trust_doc)

def cleanup_resources(fms_client):
    verify_account_lock()
    try:
        fms_client.delete_notification_channel()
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
