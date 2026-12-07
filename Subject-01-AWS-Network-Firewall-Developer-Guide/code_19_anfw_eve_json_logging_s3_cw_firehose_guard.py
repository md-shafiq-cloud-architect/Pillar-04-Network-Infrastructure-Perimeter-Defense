# Topic: Suricata EVE JSON Logging (Flow/Alert/TLS) & S3/CloudWatch Destination Guard
# Keywords/Synonyms: eve-json, flow-logs, alert-logs, tls-logs, engine-fw-td, source-account
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [2, 8, 17, 23, 24, 25, 26]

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
                "network-firewall:UpdateLoggingConfiguration",
                "logs:CreateLogDelivery",
                "logs:DeleteLogDelivery"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account ID mismatch")
    return True

def validate_logging_destinations_and_s3_policy(log_configs, s3_bucket_policy=None):
    valid_types = {"FLOW", "ALERT", "TLS"}
    for cfg in log_configs:
        if cfg.get("LogType") not in valid_types:
            raise ValueError(f"LOG_BLOCK: Invalid LogType {cfg.get('LogType')}.")
        if cfg.get("LogDestinationType") == "S3":
            if not s3_bucket_policy or EXPECTED_ACCOUNT_ID not in str(s3_bucket_policy):
                raise PermissionError("S3_POLICY_BLOCK: S3 log destination requires aws:SourceAccount bucket policy.")
    return {"configured_logs": [c["LogType"] for c in log_configs], "verified": True}

def cleanup_resources(firewall_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.update_logging_configuration(FirewallName=firewall_name, LoggingConfiguration={"LogDestinationConfigs": []})
        return {"cleanup": "LOGGING_DISABLED_BEFORE_DELETE", "firewall": firewall_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
