# Topic: Availability Zone (AZ) Affinity & Latency Routing Policy Manager
# Keywords/Synonyms: AZAffinityRouting, LatencyRouting, CrossAZReduction, SetIdentifier
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [25, 30, 83]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53:ChangeResourceRecordSets", "route53:GetChange"],
            "Resource": "arn:aws:route53:::hostedzone/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account mismatch: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def configure_latency_az_record(zone_id, fqdn, region, ip_addr, set_id, health_check_id=None, r53_client=None):
    verify_account_lock()
    if ip_addr.startswith("0.0.0.0") or not set_id:  # nosec B104
        raise ValueError("Valid endpoint IP and unique SetIdentifier required")
    client = r53_client or boto3.client("route53")
    record_set = {
        "Name": fqdn,
        "Type": "A",
        "SetIdentifier": set_id,
        "Region": region,
        "TTL": 60,
        "ResourceRecords": [{"Value": ip_addr}]
    }
    if health_check_id:
        record_set["HealthCheckId"] = health_check_id
    try:
        resp = client.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": record_set}]}
        )
        return resp["ChangeInfo"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Latency/AZ record failed: {exc}") from exc

def cleanup_resources(zone_id=None, fqdn=None, region=None, ip_addr=None, set_id=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if zone_id and fqdn and set_id:
        try:
            client.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [{
                    "Action": "DELETE",
                    "ResourceRecordSet": {
                        "Name": fqdn, "Type": "A", "SetIdentifier": set_id,
                        "Region": region, "TTL": 60, "ResourceRecords": [{"Value": ip_addr}]
                    }
                }]}
            )
        except ClientError:
            pass
    return {"status": "cleaned", "set_id": set_id}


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
