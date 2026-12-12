# Topic: AWS Shield Network Security Director Topology & Public Exposure Finding Audit
# Keywords/Synonyms: Shield Network Security Director, Delegated Administrator, Topology Audit, Block 0.0.0.0/0 SSH RDP
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [1, 60, 61, 62]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
HIGH_RISK_EXPOSED_PORTS = {22, 3389}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NetworkSecurityDirectorAudit",
            "Effect": "Allow",
            "Action": [
                "network-security-director:ListResources",
                "network-security-director:GetFindings",
                "network-security-director:ListAccountSummaries"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} failed lock.")
    return True

def audit_network_topology_findings(is_org_member, is_management_account, sg_rules):
    verify_account_lock()
    if not is_org_member:
        raise ValueError("ORG BLOCK: AWS Shield Network Security Director requires AWS Organizations.")
    if is_management_account:
        raise ValueError("DELEGATION BLOCK: Use a delegated member account rather than the management account.")

    critical_findings = []
    for rule in sg_rules:
        cidr = rule.get("CidrIp", "")
        from_port = int(rule.get("FromPort", 0))
        to_port = int(rule.get("ToPort", 0))
        if cidr == "0.0.0.0/0" and any(from_port <= p <= to_port for p in HIGH_RISK_EXPOSED_PORTS):
            critical_findings.append({"Severity": "CRITICAL", "Issue": f"Public 0.0.0.0/0 exposure on port {from_port}-{to_port}"})

    if critical_findings:
        raise ValueError(f"FINDING BLOCK: {len(critical_findings)} CRITICAL topology exposures detected.")
    return {"Status": "COMPLIANT", "CriticalFindings": 0}

def cleanup_resources(findings_cache):
    verify_account_lock()
    if isinstance(findings_cache, list):
        findings_cache.clear()
    return True
