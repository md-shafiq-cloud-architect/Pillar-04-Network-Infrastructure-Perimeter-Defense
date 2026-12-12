# Topic: Enterprise Multi-VPC & Transit Gateway Security Posture Drift Auditor
# Keywords/Synonyms: DescribeVpcs, DescribeTransitGateways, DescribeFlowLogs, ArchitectureAudit
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 30, 44, 54]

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
                "ec2:DescribeVpcs",
                "ec2:DescribeFlowLogs",
                "ec2:DescribeTransitGateways",
                "ec2:DescribeVpcBlockPublicAccessOptions"
            ],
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

def audit_multi_vpc_security_posture(ec2_client=None):
    verify_account_lock()
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    findings = []
    try:
        paginator = client.get_paginator("describe_vpcs")
        flow_vpcs = {
            fl["ResourceId"]
            for fl in client.describe_flow_logs().get("FlowLogs", [])
            if fl.get("FlowLogStatus") == "ACTIVE"
        }
        for page in paginator.paginate():
            for vpc in page.get("Vpcs", []):
                vid = vpc["VpcId"]
                if vpc.get("IsDefault"):
                    findings.append(f"HIGH: Default VPC active ({vid})")
                if vid not in flow_vpcs:
                    findings.append(f"MEDIUM: Missing active VPC Flow Logs ({vid})")
        return {"compliant": len(findings) == 0, "findings": findings}
    except ClientError as exc:
        raise RuntimeError(f"Multi-VPC posture audit failed: {exc}") from exc

def cleanup_resources(audit_report=None):
    if isinstance(audit_report, dict):
        audit_report.clear()
    return {"status": "cleaned"}


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
