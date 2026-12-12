# Topic: AWS Verified Access Service Quotas & Connectivity Client v1.1.2 Config Audit
# Keywords/Synonyms: Service Quotas, Connectivity Client 1.1.2, Export Client Configuration, Idle Timeout 60s
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [30, 31, 32, 58]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
DEFAULT_QUOTAS = {"instances": 5, "groups": 10, "trust_providers": 15, "endpoints": 50, "client_concurrent_instances": 5}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AuditQuotasAndExportClientConfig",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeVerifiedAccessInstances",
                "ec2:DescribeVerifiedAccessGroups",
                "ec2:DescribeVerifiedAccessTrustProviders",
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:ExportVerifiedAccessInstanceClientConfiguration"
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

def audit_quotas_and_export_client_config(ec2_client, instance_id, active_counts):
    verify_account_lock()
    for resource_key, limit in DEFAULT_QUOTAS.items():
        current = int(active_counts.get(resource_key, 0))
        if current > limit:
            raise ValueError(f"QUOTA BLOCK: Active {resource_key} ({current}) exceeds default regional quota ({limit}).")

    try:
        resp = ec2_client.export_verified_access_instance_client_configuration(
            VerifiedAccessInstanceId=instance_id
        )
        config_payload = {
            "Version": resp.get("Version", "1.1.2"),
            "VerifiedAccessInstanceId": resp.get("VerifiedAccessInstanceId", instance_id),
            "Region": resp.get("Region", "us-east-1"),
            "DeviceValidationDomain": resp.get("DeviceValidationDomain", "")
        }
        return json.dumps(config_payload)
    except ClientError as exc:
        raise RuntimeError(f"Client config export failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(exported_config_buffer):
    verify_account_lock()
    if isinstance(exported_config_buffer, list):
        exported_config_buffer.clear()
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
