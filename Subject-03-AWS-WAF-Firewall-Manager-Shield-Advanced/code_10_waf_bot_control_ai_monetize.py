# Topic: AWS WAF Bot Control (COMMON/TARGETED) & AI Traffic Monetize (HTTP 402) Guard
# Keywords/Synonyms: AWSManagedRulesBotControlRuleSet, CategoryAI, Monetize Action, HTTP 402 Payment Required
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [2, 4, 14, 15, 26, 27, 28, 32]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_BOT_LEVELS = {"COMMON", "TARGETED"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BotControlAndAiMonetization",
            "Effect": "Allow",
            "Action": [
                "wafv2:UpdateWebACL",
                "wafv2:GetRevenueStatisticsSummary",
                "wafv2:ListSettlementRecords"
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

def build_bot_control_and_ai_monetize_rules(inspection_level="TARGETED", enable_ml=True, scope="CLOUDFRONT", price_multiplier=5):
    verify_account_lock()
    level = inspection_level.upper().strip()
    if level not in ALLOWED_BOT_LEVELS:
        raise ValueError(f"LEVEL BLOCK: InspectionLevel must be COMMON or TARGETED, got '{inspection_level}'.")
    if scope != "CLOUDFRONT":
        raise ValueError("MONETIZE BLOCK: AWS WAF Monetize (HTTP 402) action is supported only on CLOUDFRONT scope.")
    if not (1 <= int(price_multiplier) <= 100):
        raise ValueError("PRICE BLOCK: Monetize PriceMultiplier must be between 1 and 100.")

    bot_rule = {
        "Name": "AWSBotControlGuard",
        "Priority": 20,
        "OverrideAction": {"None": {}},
        "Statement": {
            "ManagedRuleGroupStatement": {
                "VendorName": "AWS",
                "Name": "AWSManagedRulesBotControlRuleSet",
                "ManagedRuleGroupConfigs": [
                    {"AWSManagedRulesBotControlRuleSet": {"InspectionLevel": level, "EnableMachineLearning": bool(enable_ml)}}
                ]
            }
        },
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "BotControl"}
    }
    monetize_ai_rule = {
        "Name": "MonetizeVerifiedAiBots",
        "Priority": 21,
        "Action": {"Monetize": {}},
        "Statement": {
            "LabelMatchStatement": {
                "Scope": "LABEL",
                "Key": "awswaf:managed:aws:bot-control:bot:category:ai"
            }
        },
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "MonetizeAI"}
    }
    return [bot_rule, monetize_ai_rule]

def cleanup_resources(bot_rules):
    verify_account_lock()
    if isinstance(bot_rules, list):
        bot_rules.clear()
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
