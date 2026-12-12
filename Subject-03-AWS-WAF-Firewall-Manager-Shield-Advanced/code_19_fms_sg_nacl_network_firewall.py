# Topic: Firewall Manager VPC Security Group, NACL (FMManaged) & /28 Network Firewall Guard
# Keywords/Synonyms: Security Group Usage Audit, NACL Rule 1-32766, Network Firewall /28 Subnet, Asymmetric Routing
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced
# Linked Notes: Subject-03 -> Notes [64, 65, 67, 69, 70]

import os
import ipaddress
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FmsNetworkAndSecurityGroupControl",
            "Effect": "Allow",
            "Action": [
                "fms:PutPolicy",
                "fms:GetViolationDetails",
                "ec2:DescribeNetworkAcls",
                "ec2:DescribeSecurityGroups"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} rejected.")
    return True

def validate_fms_nacl_and_firewall_subnet(nacl_rules, firewall_subnet_cidr, monitor_routes=True):
    verify_account_lock()
    if not monitor_routes:
        raise ValueError("ROUTE BLOCK: VPC route table monitoring must be enabled to detect asymmetric routing.")
    net = ipaddress.ip_network(firewall_subnet_cidr, strict=True)
    if net.prefixlen > 28:
        raise ValueError(f"SUBNET BLOCK: Firewall subnet CIDR '{firewall_subnet_cidr}' must be at least /28.")
    if len(nacl_rules) > 5:
        raise ValueError("NACL BLOCK: Firewall Manager NACL policy supports max 5 first/last rules per direction.")

    return {
        "FirewallSubnetCidr": str(net),
        "NaclTag": {"Key": "FMManaged", "Value": "true"},
        "CustomerRuleStartPriority": 5000,
        "LastRuleReverseStartPriority": 32766
    }

def cleanup_resources(network_policy_state):
    verify_account_lock()
    if isinstance(network_policy_state, dict):
        network_policy_state.clear()
    return True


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
