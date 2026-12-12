# Topic: Stateless Custom Network ACL with Ephemeral Ports & PMTUD ICMP Guard
# Keywords/Synonyms: CreateNetworkAcl, CreateNetworkAclEntry, EphemeralPorts, PMTUD, ICMP
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [33, 34, 35, 55]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:CreateNetworkAcl", "ec2:CreateNetworkAclEntry", "ec2:DeleteNetworkAclEntry", "ec2:DeleteNetworkAcl"],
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

def build_hardened_custom_nacl(vpc_id, ephemeral_from=1024, ephemeral_to=65535, ec2_client=None):
    verify_account_lock()
    if ephemeral_from < 1024 or ephemeral_to > 65535 or ephemeral_from >= ephemeral_to:
        raise ValueError("Invalid ephemeral port range; must be within 1024-65535")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        nacl_id = client.create_network_acl(VpcId=vpc_id)["NetworkAcl"]["NetworkAclId"]
        client.create_network_acl_entry(
            NetworkAclId=nacl_id, RuleNumber=100, Protocol="6", RuleAction="allow",
            Egress=False, CidrBlock="0.0.0.0/0", PortRange={"From": ephemeral_from, "To": ephemeral_to}
        )
        client.create_network_acl_entry(
            NetworkAclId=nacl_id, RuleNumber=110, Protocol="1", RuleAction="allow",
            Egress=False, CidrBlock="0.0.0.0/0", IcmpTypeCode={"Type": 3, "Code": 4}
        )
        return nacl_id
    except ClientError as exc:
        raise RuntimeError(f"Custom NACL setup failed: {exc}") from exc

def cleanup_resources(nacl_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if nacl_id:
        for rule_num in (100, 110):
            try:
                client.delete_network_acl_entry(NetworkAclId=nacl_id, RuleNumber=rule_num, Egress=False)
            except ClientError:
                pass
        try:
            client.delete_network_acl(NetworkAclId=nacl_id)
        except ClientError:
            pass
    return {"status": "cleaned", "nacl_id": nacl_id}
