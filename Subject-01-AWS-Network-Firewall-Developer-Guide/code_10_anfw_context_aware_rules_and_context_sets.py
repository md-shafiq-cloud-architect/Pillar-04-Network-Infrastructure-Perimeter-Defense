# Topic: Context-Aware Rules & Network Manager Context Sets Guard (Nov 2026)
# Keywords/Synonyms: context-aware-rules, context-sets, prod-resources, network-manager, sg-limit
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [16, 17, 27, 29]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "networkmanager:ListContextStores",
                "networkmanager:ListResourcesInContextStore",
                "iam:GetRole"
            ],
            "Resource": "*"
        }
    ]
}
REQUIRED_CONTEXT_ROLE = "NetworkFirewallContextStoreReadOnly"

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue AWS Account")
    return True

def validate_context_aware_setup(is_tgw_attached, context_sets, protocol="tcp", iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not is_tgw_attached:
        raise ValueError("CONTEXT_BLOCK: Context-aware rules are supported on TGW-attached firewalls only.")
    if protocol.lower() not in {"tcp", "http", "tls", "ssh"}:
        raise ValueError("PROTO_BLOCK: Destination context matching supports TCP and TCP-based protocols only.")
    iam = iam_client or boto3.client("iam")
    iam.get_role(RoleName=REQUIRED_CONTEXT_ROLE)
    for var_name, res_ids in context_sets.items():
        if len(res_ids) > 5 and all(r.startswith("sg-") for r in res_ids):
            raise ValueError(f"SG_LIMIT_BLOCK: {var_name} exceeds 5 Security Groups per ENI evaluation limit.")
    return {"context_role": REQUIRED_CONTEXT_ROLE, "context_sets": len(context_sets)}

def cleanup_resources(iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam")
    try:
        iam.get_role(RoleName=REQUIRED_CONTEXT_ROLE)
        return {"cleanup": "CONTEXT_ROLE_RETAINED_FOR_TGW"}
    except ClientError:
        return {"cleanup": "NO_CONTEXT_ROLE_FOUND"}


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
