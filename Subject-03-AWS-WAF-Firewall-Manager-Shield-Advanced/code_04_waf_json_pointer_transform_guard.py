# Topic: JSON Body Pointer Inspection & Pre-Parse HPP Text Transformation Guard
# Keywords/Synonyms: JsonBody, JsonPointer, InvalidFallbackBehavior, HTTP Parameter Pollution, Pre-Parse Transformation
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [5, 6]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_FALLBACKS = {"MATCH", "NO_MATCH", "EVALUATE_AS_STRING"}
ALLOWED_PRE_PARSE = {"URL_DECODE", "COMBINE_DUPLICATE_QUERY_ARGS_BY_COMMA", "REPLACE_SEMICOLONS_WITH_AMPERSANDS"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BuildJsonAndHppRules",
            "Effect": "Allow",
            "Action": [
                "wafv2:CheckCapacity",
                "wafv2:CreateRuleGroup"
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

def build_json_pointer_hpp_statement(json_pointers, fallback="MATCH", pre_parse_transforms=None):
    verify_account_lock()
    if fallback not in ALLOWED_FALLBACKS:
        raise ValueError(f"FALLBACK BLOCK: Invalid JSON fallback '{fallback}'.")
    for ptr in json_pointers:
        if not str(ptr).startswith("/"):
            raise ValueError(f"POINTER BLOCK: JSON pointer '{ptr}' must start with '/'.")

    transforms = pre_parse_transforms or ["URL_DECODE", "COMBINE_DUPLICATE_QUERY_ARGS_BY_COMMA"]
    if len(transforms) > 10 or any(t not in ALLOWED_PRE_PARSE for t in transforms):
        raise ValueError("TRANSFORM BLOCK: Invalid or >10 pre-parse text transformations.")

    return {
        "FieldToMatch": {
            "JsonBody": {
                "MatchPattern": {"IncludedPaths": list(json_pointers)},
                "MatchScope": "VALUE",
                "InvalidFallbackBehavior": fallback,
                "OversizeHandling": "MATCH"
            }
        },
        "PreParseTextTransformations": [{"Priority": i, "Type": t} for i, t in enumerate(transforms)]
    }

def cleanup_resources(statement_cache):
    verify_account_lock()
    if isinstance(statement_cache, dict):
        statement_cache.clear()
    return True
