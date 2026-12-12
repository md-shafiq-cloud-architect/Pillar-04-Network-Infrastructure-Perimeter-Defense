# Topic: Centralized Interface & Gateway VPC Endpoint with Policy Size Guard
# Keywords/Synonyms: CreateVpcEndpoint, PrivateLink, GatewayEndpoint, InterfaceEndpoint
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 4, 14, 38]

import os
import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:CreateVpcEndpoint", "ec2:ModifyVpcEndpoint", "ec2:DeleteVpcEndpoints"],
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

def deploy_central_interface_endpoint(vpc_id, service_name, subnet_ids, sg_ids, policy_doc, ec2_client=None):
    verify_account_lock()
    policy_str = json.dumps(policy_doc)
    if len(policy_str) > 20480:
        raise ValueError("VPC Endpoint policy exceeds 20,480 character limit")
    if len(subnet_ids) < 2:
        raise ValueError("Centralized endpoint requires at least 2 AZ subnets")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        resp = client.create_vpc_endpoint(
            ClientToken=f"vpce-{uuid.uuid4()}",
            VpcEndpointType="Interface",
            VpcId=vpc_id,
            ServiceName=service_name,
            SubnetIds=subnet_ids,
            SecurityGroupIds=sg_ids,
            PrivateDnsEnabled=False,
            PolicyDocument=policy_str
        )
        return resp["VpcEndpoint"]["VpcEndpointId"]
    except ClientError as exc:
        raise RuntimeError(f"VPC Endpoint creation failed: {exc}") from exc

def cleanup_resources(endpoint_ids=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if endpoint_ids:
        try:
            client.delete_vpc_endpoints(VpcEndpointIds=endpoint_ids)
        except ClientError:
            pass
    return {"status": "cleaned", "endpoint_ids": endpoint_ids}
