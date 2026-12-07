# Topic: Resolved IP Validation & Route 53 DNS Firewall Spoofing Guard
# Keywords/Synonyms: resolved-ip-validation, route53-dns-firewall, rslvr-frg, spoofing-prevention
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [19, 23, 25, 29]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53resolver:GetFirewallRuleGroup", "network-firewall:UpdateFirewallPolicy"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account Context")
    return True

def validate_resolved_ip_config(dns_fw_rg_id, policy_action, cache_soak_hours=24, same_az_enforced=True):
    if not str(dns_fw_rg_id).startswith("rslvr-frg-"):
        raise ValueError("DNS_FW_BLOCK: Valid Route 53 Resolver DNS Firewall Rule Group (rslvr-frg-*) required.")
    if not same_az_enforced:
        raise ValueError("AZ_BLOCK: Resolved IP validation requires Same-AZ routing or TGW firewall to avoid false drops.")
    if policy_action in {"DROP", "REJECT"} and cache_soak_hours < 24:
        raise ValueError("SOAK_BLOCK: Run Resolved IP validation in ALERT mode for at least 24 hours before DROP/REJECT.")
    return {"dns_rule_group": dns_fw_rg_id, "action": policy_action, "soak_hours": cache_soak_hours}

def cleanup_resources(sts_client=None):
    verify_account_lock(sts_client)
    return {"cleanup": "RESOLVED_IP_AUDIT_CLEAN"}
