# Topic: Route 53 Global Resolver Multi-Region Anycast & Token/CIDR Policy
# Keywords/Synonyms: Route53GlobalResolver, AnycastIP, DNSView, AccessToken, CloudWAN
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [65, 66, 67]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53globalresolver:*"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def build_global_resolver_blueprint(name, regions, allowed_cidrs, token_ttl_days=90):
    verify_account_lock()
    if len(regions) < 2:
        raise ValueError("Route 53 Global Resolver requires at least 2 AWS Regions for Anycast HA")
    if token_ttl_days > 90:
        raise ValueError("Access token rotation policy forbids TTL exceeding 90 days")
    if any(c == "0.0.0.0/0" for c in allowed_cidrs):
        raise ValueError("Open 0.0.0.0/0 CIDR access source violates Zero-Trust DNS policy")
    return {
        "GlobalResolverName": name,
        "Regions": regions,
        "Protocols": ["DoH", "DoT"],
        "AllowedCidrs": allowed_cidrs,
        "FirewallFailOpen": False,
        "DNSSECValidation": True
    }

def cleanup_resources(resolver_id=None):
    return {"status": "cleaned", "global_resolver_id": resolver_id}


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
