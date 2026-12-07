# Topic: Next Gen Firewall Engine (Priority) vs. IPS Engine & Bypass Guard
# Keywords/Synonyms: firewall-engine, ips-engine, bypass-ips, accept-flow-pass-flow, hook-anchoring
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 8, 9, 10, 11, 28]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["network-firewall:DescribeRuleGroup", "network-firewall:DeleteRuleGroup"],
            "Resource": [
                f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall-rulegroup/*",
                f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:ips-rulegroup/*"
            ]
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account ID mismatch")
    return True

def validate_next_gen_rule_grammar(rule_type, modeled_rule):
    if rule_type == "FIREWALL":
        prio = int(modeled_rule.get("Priority", 0))
        if not (1 <= prio <= 65535):
            raise ValueError("PRIORITY_BLOCK: Firewall engine rule Priority must be 1 to 65535.")
        if modeled_rule.get("Protocol") == "tls" and modeled_rule.get("Hook") != "tls:client_hello":
            raise ValueError("HOOK_BLOCK: TLS SNI rules in Next Gen Firewall must anchor to tls:client_hello.")
        if modeled_rule.get("BypassIPSEnabled") and modeled_rule.get("ActionScope") != "flow":
            raise ValueError("BYPASS_BLOCK: IPS bypass (accept:flow,pass:flow) requires flow action scope.")
    elif rule_type == "IPS":
        if "Priority" in modeled_rule:
            raise ValueError("IPS_BLOCK: IPS rules evaluate by action-order (pass->drop->reject->alert), not Priority.")
    else:
        raise ValueError(f"TYPE_BLOCK: Unknown Next Gen rule group type {rule_type}.")
    return {"validated": True, "type": rule_type}

def cleanup_resources(rule_group_name, group_type="FIREWALL", nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_rule_group(RuleGroupName=rule_group_name, Type=group_type)
        return {"cleanup": "NEXT_GEN_RG_DELETED", "name": rule_group_name}
    except ClientError:
        return {"cleanup": "RG_ALREADY_CLEAN"}
