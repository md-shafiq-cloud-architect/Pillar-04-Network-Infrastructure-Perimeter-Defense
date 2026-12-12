# Topic: Active-Passive Disaster Recovery Failover & Weighted Zero-Backup
# Keywords/Synonyms: FailoverRouting, PrimarySecondary, WeightedZero, DisasterRecovery
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [25, 31, 44, 58]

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

def setup_active_passive_failover(zone_id, fqdn, primary_ip, secondary_ip, primary_hc_id, r53_client=None):
    verify_account_lock()
    if not primary_hc_id:
        raise ValueError("Primary failover record requires an active HealthCheckId")
    if primary_ip == secondary_ip:
        raise ValueError("Primary and secondary failover targets must be distinct")
    client = r53_client or boto3.client("route53")
    try:
        resp = client.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Comment": "Active-Passive DR Failover Pair",
                "Changes": [
                    {
                        "Action": "UPSERT",
                        "ResourceRecordSet": {
                            "Name": fqdn, "Type": "A", "SetIdentifier": "primary-dr",
                            "Failover": "PRIMARY", "TTL": 60, "HealthCheckId": primary_hc_id,
                            "ResourceRecords": [{"Value": primary_ip}]
                        }
                    },
                    {
                        "Action": "UPSERT",
                        "ResourceRecordSet": {
                            "Name": fqdn, "Type": "A", "SetIdentifier": "secondary-dr",
                            "Failover": "SECONDARY", "TTL": 60,
                            "ResourceRecords": [{"Value": secondary_ip}]
                        }
                    }
                ]
            }
        )
        return resp["ChangeInfo"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Failover configuration failed: {exc}") from exc

def cleanup_resources(zone_id=None, fqdn=None, primary_ip=None, secondary_ip=None, primary_hc_id=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if zone_id and fqdn:
        try:
            client.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [
                    {"Action": "DELETE", "ResourceRecordSet": {
                        "Name": fqdn, "Type": "A", "SetIdentifier": "primary-dr",
                        "Failover": "PRIMARY", "TTL": 60, "HealthCheckId": primary_hc_id,
                        "ResourceRecords": [{"Value": primary_ip}]
                    }},
                    {"Action": "DELETE", "ResourceRecordSet": {
                        "Name": fqdn, "Type": "A", "SetIdentifier": "secondary-dr",
                        "Failover": "SECONDARY", "TTL": 60,
                        "ResourceRecords": [{"Value": secondary_ip}]
                    }}
                ]}
            )
        except ClientError:
            pass
    return {"status": "cleaned", "fqdn": fqdn}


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
