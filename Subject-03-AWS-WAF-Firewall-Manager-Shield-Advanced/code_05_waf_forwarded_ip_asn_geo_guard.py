# Topic: Forwarded Client IP (X-Forwarded-For), IPSet & ASN/Geo Match Guard
# Keywords/Synonyms: ForwardedIPConfig, CreateIPSet, ASNMatchStatement, GeoMatchStatement, Block 0.0.0.0/0
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [5, 6, 21]

import os
import ipaddress
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageIpSetsAndGeoAsnRules",
            "Effect": "Allow",
            "Action": [
                "wafv2:CreateIPSet",
                "wafv2:GetIPSet",
                "wafv2:DeleteIPSet"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} unauthorized.")
    return True

def create_hardened_ip_set(wafv2_client, name, scope, cidr_list, ip_version="IPV4"):
    verify_account_lock()
    if not cidr_list or len(cidr_list) > 10000:
        raise ValueError("QUOTA BLOCK: IP set must contain 1 to 10,000 CIDRs.")
    for cidr in cidr_list:
        net = ipaddress.ip_network(cidr, strict=True)
        if net.prefixlen == 0:
            raise ValueError("CIDR BLOCK: /0 wildcard CIDR ranges are strictly prohibited in AWS WAF IP sets.")

    try:
        resp = wafv2_client.create_ip_set(
            Name=name,
            Scope=scope,
            IPAddressVersion=ip_version,
            Addresses=list(cidr_list)
        )
        return resp["Summary"]
    except ClientError as exc:
        raise RuntimeError(f"CreateIPSet failed: {exc.response['Error']['Message']}") from exc

def cleanup_resources(wafv2_client, name, scope, ip_set_id, lock_token):
    verify_account_lock()
    if not ip_set_id or not lock_token:
        return False
    try:
        wafv2_client.delete_ip_set(Name=name, Scope=scope, Id=ip_set_id, LockToken=lock_token)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "WAFNonexistentItemException":
            return True
        raise
