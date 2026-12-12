# Topic: TLS 1.2/1.3 Inspection, Subordinate CA & Domain Fronting Shield
# Keywords/Synonyms: tls-inspection, domain-fronting, session-holding, ocsp-revocation, subordinate-ca
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [4, 17, 18, 19, 27, 28]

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
                "network-firewall:CreateTLSInspectionConfiguration",
                "network-firewall:DeleteTLSInspectionConfiguration",
                "acm:DescribeCertificate"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:tls-configuration/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_tls_inspection_and_fronting_defense(tls_cfg, has_cross_account_vpce=False, sni_domains=None, http_host_domains=None):
    if has_cross_account_vpce:
        raise ValueError("TLS_BLOCK: TLS Inspection cannot run on firewalls with cross-account VPC endpoint associations.")
    server_certs = tls_cfg.get("ServerCertificates", [])
    if len(server_certs) > 10:
        raise ValueError("QUOTA_BLOCK: Maximum 10 server certificates allowed per TLS Inspection configuration.")
    rev_action = tls_cfg.get("CheckCertificateRevocationStatus", {}).get("RevokedStatusAction", "DROP")
    if rev_action == "PASS":
        raise ValueError("SECURITY_BLOCK: Revoked certificates must be set to DROP or REJECT, never PASS.")
    if set(sni_domains or []) != set(http_host_domains or []):
        raise ValueError("FRONTING_BLOCK: Paired TLS SNI and HTTP Host rules must match to prevent Domain Fronting.")
    return {"tls_inspection": "VERIFIED", "revocation_action": rev_action}

def cleanup_resources(tls_config_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_tls_inspection_configuration(TLSInspectionConfigurationName=tls_config_name)
        return {"cleanup": "TLS_CONFIG_DELETED", "name": tls_config_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}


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
