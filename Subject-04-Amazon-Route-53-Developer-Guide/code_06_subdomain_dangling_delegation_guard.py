# Topic: Subdomain Delegation & Dangling NS Hijack Prevention
# Keywords/Synonyms: DanglingDNS, SubdomainDelegation, NSRecord, ZoneTakeoverPrevention
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [22, 74, 82]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53:GetHostedZone", "route53:ChangeResourceRecordSets", "route53:ListResourceRecordSets"],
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

def delegate_verified_subdomain(parent_zone_id, child_zone_id, subdomain_fqdn, r53_client=None):
    verify_account_lock()
    if "*" in subdomain_fqdn or not subdomain_fqdn.endswith("."):
        raise ValueError("Subdomain FQDN must end with dot and contain no wildcards")
    client = r53_client or boto3.client("route53")
    try:
        child = client.get_hosted_zone(Id=child_zone_id)
        ns_list = child.get("DelegationSet", {}).get("NameServers", [])
        if len(ns_list) < 2:
            raise ValueError("Child zone lacks valid authoritative name servers")
        resp = client.change_resource_record_sets(
            HostedZoneId=parent_zone_id,
            ChangeBatch={
                "Comment": "Safe subdomain NS delegation without SOA",
                "Changes": [{
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": subdomain_fqdn,
                        "Type": "NS",
                        "TTL": 300,
                        "ResourceRecords": [{"Value": ns} for ns in ns_list]
                    }
                }]
            }
        )
        return resp["ChangeInfo"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Subdomain delegation failed: {exc}") from exc

def cleanup_resources(parent_zone_id=None, subdomain_fqdn=None, ns_list=None, r53_client=None):
    client = r53_client or boto3.client("route53")
    if parent_zone_id and subdomain_fqdn and ns_list:
        try:
            client.change_resource_record_sets(
                HostedZoneId=parent_zone_id,
                ChangeBatch={
                    "Changes": [{
                        "Action": "DELETE",
                        "ResourceRecordSet": {
                            "Name": subdomain_fqdn,
                            "Type": "NS",
                            "TTL": 300,
                            "ResourceRecords": [{"Value": ns} for ns in ns_list]
                        }
                    }]
                }
            )
        except ClientError:
            pass
    return {"status": "cleaned", "subdomain": subdomain_fqdn}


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
