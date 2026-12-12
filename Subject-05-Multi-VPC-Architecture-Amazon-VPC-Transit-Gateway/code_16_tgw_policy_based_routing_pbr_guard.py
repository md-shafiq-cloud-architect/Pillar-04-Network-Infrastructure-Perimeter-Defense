# Topic: Transit Gateway Policy-Based Routing (PBR) & Catch-All Guard
# Keywords/Synonyms: CreateTransitGatewayPolicyTable, CreateTransitGatewayPolicyTableEntry, PBR
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [47, 48, 49]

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
                "ec2:CreateTransitGatewayPolicyTable",
                "ec2:CreateTransitGatewayPolicyTableEntry",
                "ec2:DeleteTransitGatewayPolicyTableEntry",
                "ec2:DeleteTransitGatewayPolicyTable"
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

def deploy_pbr_inspection_policy(tgw_id, sensitive_cidr, firewall_rtb_id, default_rtb_id, ec2_client=None):
    verify_account_lock()
    if sensitive_cidr == "0.0.0.0/0":
        raise ValueError("Sensitive steering CIDR cannot be wildcard 0.0.0.0/0")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        pt = client.create_transit_gateway_policy_table(TransitGatewayId=tgw_id)["TransitGatewayPolicyTable"]
        pt_id = pt["TransitGatewayPolicyTableId"]
        client.create_transit_gateway_policy_table_entry(
            PolicyRuleNumber=100,
            TransitGatewayPolicyTableId=pt_id,
            PolicyRule={"SourceCidrBlock": sensitive_cidr, "Protocol": "6"},
            TargetRouteTableId=firewall_rtb_id
        )
        client.create_transit_gateway_policy_table_entry(
            PolicyRuleNumber=200,
            TransitGatewayPolicyTableId=pt_id,
            PolicyRule={},
            TargetRouteTableId=default_rtb_id
        )
        return pt_id
    except ClientError as exc:
        raise RuntimeError(f"PBR policy table setup failed: {exc}") from exc

def cleanup_resources(policy_table_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if policy_table_id:
        for rule_num in (100, 200):
            try:
                client.delete_transit_gateway_policy_table_entry(
                    TransitGatewayPolicyTableId=policy_table_id, PolicyRuleNumber=rule_num
                )
            except ClientError:
                pass
        try:
            client.delete_transit_gateway_policy_table(TransitGatewayPolicyTableId=policy_table_id)
        except ClientError:
            pass
    return {"status": "cleaned", "policy_table_id": policy_table_id}
