# Topic: Verified Access Network CIDR Non-HTTP (TCP/SSH) Endpoint Guard
# Keywords/Synonyms: Network CIDR Endpoint, Non-HTTP TCP, SSH Port 22, CidrOptions, Custom Subdomain DNS
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [6, 14, 16, 55, 59]

import os
import uuid
import ipaddress
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateCidrTcpEndpoint",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessEndpoint",
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:DeleteVerifiedAccessEndpoint"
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

def create_cidr_tcp_endpoint(ec2_client, group_id, cidr_block, subnet_ids, sg_ids, from_port, to_port, prefix, protocol="tcp"):
    verify_account_lock()
    if protocol.lower() != "tcp":
        raise ValueError("PROTOCOL BLOCK: Network CIDR endpoints support TCP protocol only.")
    net = ipaddress.ip_network(cidr_block, strict=True)
    if net.is_global or str(cidr_block) == "0.0.0.0/0":
        raise ValueError("CIDR BLOCK: Public or 0.0.0.0/0 CIDR ranges are strictly forbidden.")

    try:
        resp = ec2_client.create_verified_access_endpoint(
            VerifiedAccessGroupId=group_id,
            EndpointType="cidr",
            AttachmentType="vpc",
            EndpointDomainPrefix=prefix,
            SecurityGroupIds=sg_ids,
            CidrOptions={
                "Cidr": str(net),
                "PortRanges": [{"FromPort": int(from_port), "ToPort": int(to_port)}],
                "Protocol": "tcp",
                "SubnetIds": subnet_ids
            },
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessEndpoint"]["VerifiedAccessEndpointId"]
    except ClientError as exc:
        raise RuntimeError(f"CIDR Endpoint creation failed: {exc.response['Error']['Message']}") from exc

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
