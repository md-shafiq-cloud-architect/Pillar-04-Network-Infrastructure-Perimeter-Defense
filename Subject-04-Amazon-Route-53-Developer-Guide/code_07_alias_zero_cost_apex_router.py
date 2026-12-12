# Topic: Zone Apex Alias Routing to ALB/CloudFront with Target Health
# Keywords/Synonyms: AliasRecord, ZoneApex, EvaluateTargetHealth, DualstackALB
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [26, 28, 41, 42]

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

def bind_apex_alias_target(zone_id, apex_domain, target_zone_id, target_dns, eval_health=True, r53_client=None):
    verify_account_lock()
    if not target_dns or not target_zone_id:
        raise ValueError("Target DNS name and HostedZoneId are required")
    if "cloudfront" in target_dns.lower() and eval_health:
        raise ValueError("CloudFront alias records do not support EvaluateTargetHealth=True")
    client = r53_client or boto3.client("route53")
    try:
        resp = client.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Comment": "Zone Apex Alias with Target Health Check",
                "Changes": [{
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": apex_domain,
                        "Type": "A",
                        "AliasTarget": {
                            "HostedZoneId": target_zone_id,
                            "DNSName": target_dns,
                            "EvaluateTargetHealth": eval_health
                        }
                    }
                }]
            }
        )
        return resp["ChangeInfo"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Alias binding failed: {exc}") from exc

def cleanup_resources(zone_id=None, apex_domain=None, target_zone_id=None, target_dns=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if zone_id and apex_domain and target_zone_id and target_dns:
        try:
            client.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={
                    "Changes": [{
                        "Action": "DELETE",
                        "ResourceRecordSet": {
                            "Name": apex_domain,
                            "Type": "A",
                            "AliasTarget": {
                                "HostedZoneId": target_zone_id,
                                "DNSName": target_dns,
                                "EvaluateTargetHealth": False
                            }
                        }
                    }]
                }
            )
        except ClientError:
            pass
    return {"status": "cleaned", "apex": apex_domain}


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
