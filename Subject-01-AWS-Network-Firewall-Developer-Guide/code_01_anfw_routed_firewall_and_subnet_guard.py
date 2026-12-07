# Topic: AWS Network Firewall Routed Mode & Dedicated Subnet Guard
# Keywords/Synonyms: network-firewall, routed-firewall, dedicated-subnet, delete-protection, fail-closed
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 2, 3, 4]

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
                "network-firewall:CreateFirewall",
                "network-firewall:DescribeFirewall",
                "network-firewall:DeleteFirewall",
                "ec2:DescribeSubnets"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    account_id = sts.get_caller_identity().get("Account")
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account {account_id} != {EXPECTED_ACCOUNT_ID}")
    return True

def validate_dedicated_firewall_subnets(subnet_ids, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not subnet_ids:
        raise ValueError("SUBNET_GUARD: At least one dedicated firewall subnet is mandatory.")
    ec2 = ec2_client or boto3.client("ec2")
    subnets = ec2.describe_subnets(SubnetIds=subnet_ids).get("Subnets", [])
    seen_azs = set()
    for sn in subnets:
        az = sn["AvailabilityZone"]
        if az in seen_azs:
            raise ValueError(f"SUBNET_GUARD: Duplicate firewall subnet in Availability Zone {az}.")
        seen_azs.add(az)
        tags = {t["Key"]: t["Value"] for t in sn.get("Tags", [])}
        if tags.get("Role") != "FirewallDedicated":
            raise ValueError(f"SUBNET_GUARD: Subnet {sn['SubnetId']} lacks Role=FirewallDedicated tag.")
    return {"verified_azs": sorted(seen_azs), "bandwidth_per_az_gbps": 100}

def audit_firewall_posture(firewall_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    desc = nfw.describe_firewall(FirewallName=firewall_name)
    fw = desc["Firewall"]
    if not fw.get("DeleteProtection", False):
        raise ValueError(f"POSTURE_BLOCK: {firewall_name} missing DeleteProtection.")
    status = desc.get("FirewallStatus", {}).get("Status")
    if status != "READY":
        raise RuntimeError(f"FAIL_CLOSED_ALERT: Firewall {firewall_name} status is {status}.")
    return {"firewall": firewall_name, "status": status, "delete_protection": True}

def cleanup_resources(firewall_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.update_firewall_delete_protection(FirewallName=firewall_name, DeleteProtection=False)
        nfw.delete_firewall(FirewallName=firewall_name)
        return {"cleanup": "FIREWALL_DELETION_INITIATED", "firewall": firewall_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"cleanup": "ALREADY_CLEAN"}
        raise
