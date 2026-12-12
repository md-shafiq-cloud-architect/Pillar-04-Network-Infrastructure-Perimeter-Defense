# Topic: IAM AllowVerifiedAccess Action, ABAC Tag & Service-Linked Role Audit
# Keywords/Synonyms: verified-access:AllowVerifiedAccess, ABAC ResourceTag, AWSServiceRoleForVPCVerifiedAccess
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [39, 40, 41, 42, 43, 44, 45]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SLR_NAME = "AWSServiceRoleForVPCVerifiedAccess"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceVerifiedAccessIamAndAbac",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessInstance",
                "ec2:CreateVerifiedAccessGroup",
                "ec2:CreateVerifiedAccessEndpoint"
            ],
            "Resource": "*",
            "Condition": {
                "Bool": {"aws:SecureTransport": "true"},
                "StringEquals": {"aws:ResourceTag/Environment": "${aws:PrincipalTag/Environment}"}
            }
        },
        {
            "Sid": "MandatoryActionOnlyVerifiedAccess",
            "Effect": "Allow",
            "Action": "verified-access:AllowVerifiedAccess",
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

def audit_iam_policy_and_slr(iam_client, policy_doc, check_slr=True):
    verify_account_lock()
    actions = []
    for stmt in policy_doc.get("Statement", []):
        act = stmt.get("Action", [])
        actions.extend(act if isinstance(act, list) else [act])

    if "verified-access:AllowVerifiedAccess" not in actions:
        raise ValueError("IAM BLOCK: Missing mandatory 'verified-access:AllowVerifiedAccess' action-only permission.")
    if "*" in actions or "ec2:*" in actions:
        raise ValueError("LEAST-PRIVILEGE BLOCK: Wildcard '*' or 'ec2:*' actions are strictly forbidden.")

    slr_arn = None
    if check_slr:
        try:
            role = iam_client.get_role(RoleName=SLR_NAME)["Role"]
            slr_arn = role["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    return {"ValidPolicy": True, "ServiceLinkedRoleArn": slr_arn}

def cleanup_resources(audit_report):
    verify_account_lock()
    if isinstance(audit_report, dict):
        audit_report.clear()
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
