# Topic: Calculated Health Check Quorum & CloudWatch Alarm Monitor
# Keywords/Synonyms: CalculatedHealthCheck, HealthThreshold, ChildHealthChecks, Quorum
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [42, 43, 58, 59]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53:CreateHealthCheck", "route53:UpdateHealthCheck", "route53:DeleteHealthCheck"],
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

def create_calculated_quorum_check(child_ids, min_healthy=2, r53_client=None):
    verify_account_lock()
    if not child_ids or len(child_ids) > 256:
        raise ValueError("ChildHealthChecks must contain 1 to 256 health check IDs")
    if min_healthy < 1 or min_healthy > len(child_ids):
        raise ValueError("HealthThreshold must be between 1 and total child health checks")
    client = r53_client or boto3.client("route53")
    try:
        resp = client.create_health_check(
            CallerReference=f"calc-{uuid.uuid4()}",
            HealthCheckConfig={
                "Type": "CALCULATED",
                "Inverted": False,
                "Disabled": False,
                "HealthThreshold": min_healthy,
                "ChildHealthChecks": child_ids
            }
        )
        return resp["HealthCheck"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Calculated health check failed: {exc}") from exc

def cleanup_resources(health_check_id=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if health_check_id:
        try:
            client.delete_health_check(HealthCheckId=health_check_id)
        except ClientError:
            pass
    return {"status": "cleaned", "health_check_id": health_check_id}
