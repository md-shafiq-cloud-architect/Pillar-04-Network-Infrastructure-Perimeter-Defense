# Topic: AWS Active Threat Defense (MadPot) & Managed Rule Groups Override Guard
# Keywords/Synonyms: active-threat-defense, madpot, managed-rule-groups, alert-override, sns-notifications
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [2, 15, 16]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["network-firewall:ListRuleGroups", "network-firewall:DescribeRuleGroup"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account Context")
    return True

def build_managed_rule_group_reference(region, group_name, policy_version="NEXT_GEN", alert_override=True):
    if policy_version == "NEXT_GEN":
        arn = f"arn:aws:network-firewall:{region}:aws-managed:ips-rulegroup/{group_name}"
    elif policy_version == "CLASSIC":
        arn = f"arn:aws:network-firewall:{region}:aws-managed:stateful-rulegroup/{group_name}"
    else:
        raise ValueError("VERSION_BLOCK: policy_version must be NEXT_GEN or CLASSIC.")
    ref = {"ResourceArn": arn}
    if alert_override:
        ref["Override"] = {"Action": "DROP_TO_ALERT"}
    return ref

def cleanup_resources(sns_topic_arn=None, sns_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not sns_topic_arn:
        return {"cleanup": "MANAGED_RULES_STATELESS_CLEAN"}
    sns = sns_client or boto3.client("sns")
    try:
        sns.delete_topic(TopicArn=sns_topic_arn)
        return {"cleanup": "SNS_TOPIC_DELETED", "topic": sns_topic_arn}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
