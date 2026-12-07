# Topic: NAT/Proxy Firewall Explicit Proxy, Ports 3128/8443 & Spoofing Guard (Nov 2026)
# Keywords/Synonyms: nat-proxy-firewall, explicit-proxy, port-3128, port-8443, domain-spoofing-guard
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes (3, 4, 5, 6, 27, 29)

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["network-firewall:DescribeFirewall", "ec2:ReleaseAddress"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue AWS Account")
    return True

def validate_nat_proxy_configuration(http_port, https_port, ips_per_nat_gw, dns_169_blocked=True, bypass_169_configured=True):
    if http_port != 3128 or https_port != 8443:
        raise ValueError("PORT_BLOCK: NAT/Proxy default listener ports must be 3128 (HTTP) and 8443 (HTTPS).")
    if not (1 <= ips_per_nat_gw <= 8):
        raise ValueError("QUOTA_BLOCK: Each NAT/Proxy gateway supports 1 to 8 private or Elastic IPs.")
    if not dns_169_blocked or not bypass_169_configured:
        raise ValueError("SPOOF_BLOCK: Block DNS/mDNS to 169.254.169.253 and add 169.254.169.253 to Resolved IP bypass.")
    return {"mode": "NAT_PROXY", "ports": list((3128, 8443)), "ips_per_nat": ips_per_nat_gw}

def cleanup_resources(allocation_ids=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    released = []
    for alloc_id in (allocation_ids or []):
        try:
            ec2.release_address(AllocationId=alloc_id)
            released.append(alloc_id)
        except ClientError:
            pass
    return {"cleanup": "EIPS_RELEASED", "released_count": len(released)}
