# Topic: Verified Access Amazon RDS Non-HTTP (TCP) Endpoint Guard
# Keywords/Synonyms: Amazon RDS Endpoint, Non-HTTP TCP, RdsOptions, DB Proxy, Connectivity Client
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [14, 17, 30, 59]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateRdsVerifiedAccessEndpoint",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessEndpoint",
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:DeleteVerifiedAccessEndpoint",
                "rds:DescribeDBInstances",
                "rds:DescribeDBClusters",
                "rds:DescribeDBProxies"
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

def create_rds_verified_access_endpoint(ec2_client, group_id, rds_arn, rds_endpoint, port, subnet_ids, sg_ids, prefix, protocol="tcp"):
    verify_account_lock()
    if protocol.lower() != "tcp":
        raise ValueError("PROTOCOL BLOCK: RDS Verified Access endpoints support TCP protocol only.")
    if not str(rds_arn).startswith("arn:aws:rds:"):
        raise ValueError("RDS BLOCK: Valid RDS instance, cluster, or DB proxy ARN is required.")
    if len(subnet_ids) < 2:
        raise ValueError("HA BLOCK: Provide at least 2 subnets across distinct Availability Zones.")

    try:
        resp = ec2_client.create_verified_access_endpoint(
            VerifiedAccessGroupId=group_id,
            EndpointType="rds",
            AttachmentType="vpc",
            EndpointDomainPrefix=prefix,
            SecurityGroupIds=sg_ids,
            RdsOptions={
                "Protocol": "tcp",
                "Port": int(port),
                "RdsDbInstanceArn": rds_arn,
                "RdsEndpoint": rds_endpoint,
                "SubnetIds": subnet_ids
            },
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessEndpoint"]["VerifiedAccessEndpointId"]
    except ClientError as exc:
        raise RuntimeError(f"RDS Endpoint creation error: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, endpoint_id):
    verify_account_lock()
    if not endpoint_id:
        return False
    try:
        ec2_client.delete_verified_access_endpoint(
            VerifiedAccessEndpointId=endpoint_id,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVerifiedAccessEndpointId.NotFound":
            return True
        raise
