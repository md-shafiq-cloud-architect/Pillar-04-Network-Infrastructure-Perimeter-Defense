# Topic: Stateless Rule Group Symmetric Analyzer & Multiplicative Capacity Guard
# Keywords/Synonyms: stateless-rules, analyze-rule-group, multiplicative-capacity, symmetric-forwarding
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 3, 14]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "network-firewall:CreateRuleGroup",
                "network-firewall:DescribeRuleGroup",
                "network-firewall:DeleteRuleGroup"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:stateless-rulegroup/*"
        }
    ]
}
MAX_STATELESS_CAPACITY = 30000

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account ID")
    return True

def calculate_stateless_capacity(rules):
    total_wcu = 0
    for rule in rules:
        match = rule.get("RuleDefinition", {}).get("MatchAttributes", {})
        protos = max(1, len(match.get("Protocols", [])))
        srcs = max(1, len(match.get("Sources", [])))
        dsts = max(1, len(match.get("Destinations", [])))
        s_ports = max(1, len(match.get("SourcePorts", [])))
        d_ports = max(1, len(match.get("DestinationPorts", [])))
        total_wcu += protos * srcs * dsts * s_ports * d_ports
    if total_wcu > MAX_STATELESS_CAPACITY:
        raise ValueError(f"CAPACITY_BLOCK: Stateless WCU {total_wcu} exceeds 30,000 limit.")
    return total_wcu

def analyze_and_deploy_stateless_rg(rg_name, rules, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    wcu = calculate_stateless_capacity(rules)
    nfw = nfw_client or boto3.client("network-firewall")
    dry_resp = nfw.create_rule_group(
        RuleGroupName=rg_name,
        Type="STATELESS",
        Capacity=wcu,
        RuleGroup={"RulesSource": {"StatelessRulesAndCustomActions": {"StatelessRules": rules}}},
        DryRun=True,
        AnalyzeRuleGroup=True
    )
    findings = dry_resp.get("RuleGroupResponse", {}).get("AnalysisResults", [])
    if findings:
        raise RuntimeError(f"ASYMMETRIC_WARNING: Rule analyzer flagged {findings}")
    return {"rule_group": rg_name, "capacity": wcu, "analysis": "CLEAN"}

def cleanup_resources(rg_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_rule_group(RuleGroupName=rg_name, Type="STATELESS")
        return {"cleanup": "STATELESS_RG_DELETED", "name": rg_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
