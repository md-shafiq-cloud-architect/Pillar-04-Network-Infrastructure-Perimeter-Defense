# Topic: Verified Access Network Interface (ENI) Endpoint Guard
# Keywords/Synonyms: Network Interface Endpoint, ENI Endpoint, Private IP, EndpointType network-interface
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [14, 16]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateEniVerifiedAccessEndpoint",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessEndpoint",
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:DescribeNetworkInterfaces",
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
        raise PermissionError(f"BLOCKED: Unauthorized account {actual_id}")
    return True

def create_eni_verified_access_endpoint(ec2_client, group_id, eni_id, port, sg_ids, domain, cert_arn, prefix):
    verify_account_lock()
    if not str(eni_id).startswith("eni-"):
        raise ValueError("ENI BLOCK: Valid NetworkInterfaceId (eni-*) is required.")
    if not (1 <= int(port) <= 65535):
        raise ValueError("PORT BLOCK: Port must be between 1 and 65535.")
    if not str(cert_arn).startswith("arn:aws:acm:"):
        raise ValueError("TLS BLOCK: Valid ACM certificate ARN is mandatory.")

    try:
        resp = ec2_client.create_verified_access_endpoint(
            VerifiedAccessGroupId=group_id,
            EndpointType="network-interface",
            AttachmentType="vpc",
            DomainCertificateArn=cert_arn,
            ApplicationDomain=domain,
            EndpointDomainPrefix=prefix,
            SecurityGroupIds=sg_ids,
            NetworkInterfaceOptions={
                "NetworkInterfaceId": eni_id,
                "Protocol": "https",
                "Port": int(port)
            },
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessEndpoint"]["VerifiedAccessEndpointId"]
    except ClientError as exc:
        raise RuntimeError(f"ENI Endpoint failed: {exc.response['Error']['Message']}") from exc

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
