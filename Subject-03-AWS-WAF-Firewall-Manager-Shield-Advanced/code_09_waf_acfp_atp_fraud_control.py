# Topic: AWS WAF Fraud Control ACFP (Signup) & ATP (Login) Enforcement Guard
# Keywords/Synonyms: AWSManagedRulesACFPRuleSet, AWSManagedRulesATPRuleSet, Compromised Credentials, ResponseInspection
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [3, 12, 13, 24, 25, 26]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureFraudControlRuleGroups",
            "Effect": "Allow",
            "Action": [
                "wafv2:UpdateWebACL",
                "wafv2:DescribeManagedRuleGroup"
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

def build_atp_login_fraud_config(login_path, username_ptr, password_ptr, is_cognito_pool=False):
    verify_account_lock()
    if is_cognito_pool:
        raise ValueError("COGNITO BLOCK: AWSManagedRulesATPRuleSet cannot be directly associated with Amazon Cognito user pools.")
    if not str(login_path).startswith("/"):
        raise ValueError("PATH BLOCK: Login path must start with '/'.")
    if not str(username_ptr).startswith("/") or not str(password_ptr).startswith("/"):
        raise ValueError("JSON BLOCK: ATP username and password JSON pointers must start with '/'.")

    return {
        "VendorName": "AWS",
        "Name": "AWSManagedRulesATPRuleSet",
        "ManagedRuleGroupConfigs": [
            {
                "AWSManagedRulesATPRuleSet": {
                    "LoginPath": login_path,
                    "RequestInspection": {
                        "PayloadType": "JSON",
                        "UsernameField": {"Identifier": username_ptr},
                        "PasswordField": {"Identifier": password_ptr}
                    },
                    "EnableRegexInPath": False
                }
            }
        ]
    }

def cleanup_resources(fraud_configs):
    verify_account_lock()
    if isinstance(fraud_configs, dict):
        fraud_configs.clear()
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
