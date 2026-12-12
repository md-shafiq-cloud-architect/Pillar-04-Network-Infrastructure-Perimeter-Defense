# Topic: AWS WAF Token Immunity Time (60s-259200s), Domain List & Missing Token Blocker
# Keywords/Synonyms: aws-waf-token, ImmunityTime, TokenDomains, Public Suffix Block, awswaf:managed:token:absent
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [2, 23, 24, 31]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
FORBIDDEN_PUBLIC_SUFFIXES = (".gov.au", ".co.uk", ".com", ".org", ".net", ".edu", ".gov")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureWafTokensAndDomains",
            "Effect": "Allow",
            "Action": [
                "wafv2:UpdateWebACL",
                "wafv2:CreateAPIKey",
                "wafv2:DeleteAPIKey"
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

def configure_token_immunity_and_domains(token_domains, challenge_immunity_sec=300, captcha_immunity_sec=300):
    verify_account_lock()
    if int(challenge_immunity_sec) < 300 or int(challenge_immunity_sec) > 259200:
        raise ValueError("IMMUNITY BLOCK: Challenge immunity time must be between 300s and 259200s (3 days).")
    if int(captcha_immunity_sec) < 60 or int(captcha_immunity_sec) > 259200:
        raise ValueError("IMMUNITY BLOCK: CAPTCHA immunity time must be between 60s and 259200s.")
    if not token_domains:
        raise ValueError("DOMAIN BLOCK: At least one valid token domain is required.")

    for dom in token_domains:
        clean_dom = str(dom).lower().strip()
        if clean_dom in ("gov.au", "co.uk", "com", "org", "net") or any(clean_dom == s.lstrip(".") for s in FORBIDDEN_PUBLIC_SUFFIXES):
            raise ValueError(f"SUFFIX BLOCK: Top-level public suffix '{dom}' cannot be added to TokenDomains.")

    missing_token_rule = {
        "Name": "BlockMissingWafTokenOnSensitivePaths",
        "Priority": 30,
        "Action": {"Block": {}},
        "Statement": {
            "LabelMatchStatement": {
                "Scope": "LABEL",
                "Key": "awswaf:managed:token:absent"
            }
        },
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "BlockAbsentToken"}
    }
    return {
        "TokenDomains": list(token_domains),
        "ChallengeConfig": {"ImmunityTimeProperty": {"ImmunityTime": int(challenge_immunity_sec)}},
        "CaptchaConfig": {"ImmunityTimeProperty": {"ImmunityTime": int(captcha_immunity_sec)}},
        "MissingTokenRule": missing_token_rule
    }

def cleanup_resources(token_cfg_cache):
    verify_account_lock()
    if isinstance(token_cfg_cache, dict):
        token_cfg_cache.clear()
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
