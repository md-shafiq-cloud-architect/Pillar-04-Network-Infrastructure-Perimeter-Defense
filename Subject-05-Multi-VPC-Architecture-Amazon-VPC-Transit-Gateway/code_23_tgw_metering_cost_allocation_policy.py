# Topic: Transit Gateway Metering Policy & Flexible Cost Allocation (FCA)
# Keywords/Synonyms: CreateTransitGatewayMeteringPolicy, CreateTransitGatewayMeteringPolicyEntry, FinOps
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [28, 29, 51, 52]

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
                "ec2:CreateTransitGatewayMeteringPolicy",
                "ec2:CreateTransitGatewayMeteringPolicyEntry",
                "ec2:DeleteTransitGatewayMeteringPolicyEntry",
                "ec2:DeleteTransitGatewayMeteringPolicy"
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

def deploy_tgw_metering_showback(tgw_id, middlebox_ids, target_account="destination-attachment-owner", ec2_client=None):
    verify_account_lock()
    if len(middlebox_ids) > 10:
        raise ValueError("Metering policy supports maximum 10 middlebox attachments")
    if target_account not in ("source-attachment-owner", "destination-attachment-owner", "transit-gateway-owner"):
        raise ValueError("Invalid metered account target")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        pol = client.create_transit_gateway_metering_policy(
            TransitGatewayId=tgw_id,
            MiddleboxAttachmentIds=middlebox_ids
        )["TransitGatewayMeteringPolicy"]
        pol_id = pol["TransitGatewayMeteringPolicyId"]
        client.create_transit_gateway_metering_policy_entry(
            TransitGatewayMeteringPolicyId=pol_id,
            PolicyRuleNumber=100,
            MeteredAccount=target_account
        )
        return pol_id
    except ClientError as exc:
        raise RuntimeError(f"TGW metering policy failed: {exc}") from exc

def cleanup_resources(policy_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if policy_id:
        try:
            client.delete_transit_gateway_metering_policy_entry(
                TransitGatewayMeteringPolicyId=policy_id, PolicyRuleNumber=100
            )
        except ClientError:
            pass
        try:
            client.delete_transit_gateway_metering_policy(TransitGatewayMeteringPolicyId=policy_id)
        except ClientError:
            pass
    return {"status": "cleaned", "policy_id": policy_id}
