# Topic: Custom Block Responses & Synthetic Label Interpolation Guard
# Keywords/Synonyms: CustomResponse, CustomResponseBodies, Synthetic Labels, x-amzn-waf-, Dynamic Label Interpolation
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [21, 22]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_CUSTOM_CODES = {200, 400, 401, 402, 403, 404, 405, 406, 429, 503}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageCustomResponsesAndHeaders",
            "Effect": "Allow",
            "Action": [
                "wafv2:UpdateWebACL"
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

def build_custom_block_response_with_synthetic_labels(response_code=403, body_key="BlockedJson", header_name="x-blocked-request-id"):
    verify_account_lock()
    if int(response_code) not in ALLOWED_CUSTOM_CODES:
        raise ValueError(f"STATUS BLOCK: Unsupported custom response status code {response_code}.")
    if header_name.lower() == "content-type":
        raise ValueError("HEADER BLOCK: 'content-type' cannot be set in CustomResponseHeaders.")

    return {
        "Block": {
            "CustomResponse": {
                "ResponseCode": int(response_code),
                "CustomResponseBodyKey": body_key,
                "ResponseHeaders": [
                    {"Name": header_name, "Value": "${awsaf:request_id:}"},
                    {"Name": "x-client-ja4", "Value": "${awsaf:ja4:}"}
                ]
            }
        }
    }

def cleanup_resources(response_templates):
    verify_account_lock()
    if isinstance(response_templates, dict):
        response_templates.clear()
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
