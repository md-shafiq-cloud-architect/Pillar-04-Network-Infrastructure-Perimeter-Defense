# Topic: Suricata 8.0.3 Strict-Order Rules, Domain Lists & HOME_NET Guard
# Keywords/Synonyms: suricata-8, websocket-protocol, domain-list, tls-sni, home-net, rule-variables
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [11, 12, 13, 14]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["network-firewall:UpdateRuleGroup", "network-firewall:DeleteRuleGroup"],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:stateful-rulegroup/*"
        }
    ]
}
UNSUPPORTED_KEYWORDS = ("dataset:", "iprep:", "lua:", "file.data")

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_suricata_8_rules(rules_string, home_net_cidrs):
    if not home_net_cidrs:
        raise ValueError("VAR_BLOCK: Custom HOME_NET CIDRs are required for centralized inspection.")
    for kw in UNSUPPORTED_KEYWORDS:
        if kw in rules_string:
            raise ValueError(f"SURICATA_BLOCK: Unsupported Suricata keyword {kw} detected.")
    if "alert http" in rules_string and "websocket" in rules_string.lower():
        raise ValueError("SURICATA_8_BLOCK: WebSocket traffic uses 'websocket' protocol, not 'http' in Suricata 8.0.3.")
    return {"suricata_version": "8.0.3", "home_net_count": len(home_net_cidrs), "status": "VERIFIED"}

def cleanup_resources(rg_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_rule_group(RuleGroupName=rg_name, Type="STATEFUL")
        return {"cleanup": "STATEFUL_RG_DELETED", "name": rg_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
