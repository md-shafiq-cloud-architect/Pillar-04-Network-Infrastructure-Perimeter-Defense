# Topic: Critical DNS Record Set Protection & Anti-Tamper Guard
# Keywords/Synonyms: RecordSetProtection, CAA, SPF, DMARC, ChangeResourceRecordSets
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [26, 27, 32, 75]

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
        },
        {
            "Effect": "Deny",
            "Action": "route53:DeleteResourceRecordSetProtections",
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

def upsert_protected_security_records(zone_id, domain_name, ca_domain="amazon.com", r53_client=None):
    verify_account_lock()
    if not zone_id or not ca_domain:
        raise ValueError("Zone ID and authorized CA domain are required")
    if ca_domain == "*":
        raise ValueError("Wildcard CA issuer is insecure")
    client = r53_client or boto3.client("route53")
    try:
        resp = client.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Comment": "Enforce CAA and SPF email security records",
                "Changes": [
                    {
                        "Action": "UPSERT",
                        "ResourceRecordSet": {
                            "Name": domain_name,
                            "Type": "CAA",
                            "TTL": 300,
                            "ResourceRecords": [{"Value": f'0 issue "{ca_domain}"'}]
                        }
                    },
                    {
                        "Action": "UPSERT",
                        "ResourceRecordSet": {
                            "Name": domain_name,
                            "Type": "TXT",
                            "TTL": 300,
                            "ResourceRecords": [{"Value": '"v=spf1 -all"'}]
                        }
                    }
                ]
            }
        )
        return resp["ChangeInfo"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Record upsert failed: {exc}") from exc

def cleanup_resources(zone_id=None, domain_name=None, ca_domain="amazon.com", r53_client=None):
    client = r53_client or boto3.client("route53")
    if zone_id and domain_name:
        try:
            client.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={
                    "Changes": [{
                        "Action": "DELETE",
                        "ResourceRecordSet": {
                            "Name": domain_name,
                            "Type": "CAA",
                            "TTL": 300,
                            "ResourceRecords": [{"Value": f'0 issue "{ca_domain}"'}]
                        }
                    }]
                }
            )
        except ClientError:
            pass
    return {"status": "cleaned", "zone_id": zone_id}
