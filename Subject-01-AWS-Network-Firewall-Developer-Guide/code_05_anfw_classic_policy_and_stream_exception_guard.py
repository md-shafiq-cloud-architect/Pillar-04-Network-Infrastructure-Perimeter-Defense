# Topic: Classic Network Firewall Policy, TCP Idle Timeout & Stream Exception Guard
# Keywords/Synonyms: classic-policy, strict-order, stream-exception-policy, tcp-idle-timeout, forward-to-sfe
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 3, 8, 9, 12, 13]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["network-firewall:CreateFirewallPolicy", "network-firewall:DeleteFirewallPolicy"],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall-policy/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_classic_policy_hardening(policy_doc):
    stateless_default = policy_doc.get("StatelessDefaultActions", [])
    if "aws:forward_to_sfe" not in stateless_default and "aws:drop" not in stateless_default:
        raise ValueError("STATELESS_BLOCK: StatelessDefaultActions must forward_to_sfe or drop.")
    engine_opts = policy_doc.get("StatefulEngineOptions", {})
    if engine_opts.get("RuleOrder") != "STRICT_ORDER":
        raise ValueError("ORDER_BLOCK: Production Classic Policy must enforce STRICT_ORDER evaluation.")
    stream_policy = engine_opts.get("StreamExceptionPolicy", "DROP")
    if stream_policy == "CONTINUE":
        raise ValueError("SECURITY_BLOCK: StreamExceptionPolicy CONTINUE is insecure; use DROP or REJECT.")
    idle_timeout = int(engine_opts.get("FlowTimeouts", {}).get("TcpIdleTimeoutSeconds", 350))
    if not (60 <= idle_timeout <= 6000):
        raise ValueError("TIMEOUT_BLOCK: TcpIdleTimeoutSeconds must be between 60 and 6000 seconds.")
    return {"rule_order": "STRICT_ORDER", "stream_policy": stream_policy, "tcp_idle_timeout": idle_timeout}

def cleanup_resources(policy_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_firewall_policy(FirewallPolicyName=policy_name)
        return {"cleanup": "CLASSIC_POLICY_DELETED", "policy": policy_name}
    except ClientError:
        return {"cleanup": "POLICY_ALREADY_CLEAN"}
