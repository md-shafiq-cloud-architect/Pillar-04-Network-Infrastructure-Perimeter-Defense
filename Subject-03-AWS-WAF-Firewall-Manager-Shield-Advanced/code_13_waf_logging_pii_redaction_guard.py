# Topic: AWS WAFv2 Traffic Logging (aws-waf-logs-*) & PII Data Protection Redaction Guard
# Keywords/Synonyms: PutLoggingConfiguration, aws-waf-logs-, RedactedFields, DataProtectionConfig, HASH SUBSTITUTION
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [32, 33, 34, 35, 36]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REQUIRED_LOG_PREFIX = "aws-waf-logs-"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigureWafLoggingAndPiiProtection",
            "Effect": "Allow",
            "Action": [
                "wafv2:PutLoggingConfiguration",
                "wafv2:GetLoggingConfiguration",
                "wafv2:DeleteLoggingConfiguration",
                "logs:CreateLogDelivery",
                "logs:PutResourcePolicy"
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

def enable_hardened_waf_logging(wafv2_client, web_acl_arn, log_dest_arn, sensitive_headers=None):
    verify_account_lock()
    dest_name = str(log_dest_arn).split(":")[-1].split("/")[-1]
    if not dest_name.startswith(REQUIRED_LOG_PREFIX):
        raise ValueError(f"PREFIX BLOCK: Log destination '{dest_name}' must start with '{REQUIRED_LOG_PREFIX}'.")

    headers_to_redact = sensitive_headers or ["authorization", "cookie"]
    redacted_fields = [{"SingleHeader": {"Name": h.lower()}} for h in headers_to_redact]

    try:
        resp = wafv2_client.put_logging_configuration(
            LoggingConfiguration={
                "ResourceArn": web_acl_arn,
                "LogDestinationConfigs": [log_dest_arn],
                "RedactedFields": redacted_fields
            }
        )
        return resp["LoggingConfiguration"]
    except ClientError as exc:
        raise RuntimeError(f"PutLoggingConfiguration failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(wafv2_client, web_acl_arn):
    verify_account_lock()
    if not web_acl_arn:
        return False
    try:
        wafv2_client.delete_logging_configuration(ResourceArn=web_acl_arn)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "WAFNonexistentItemException":
            return True
        raise
