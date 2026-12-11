# Topic: Verified Access Load Balancer Endpoint with Multi-AZ & ACM TLS Guard
# Keywords/Synonyms: Load Balancer Endpoint, Internal ALB, Multi-AZ High Availability, ACM Certificate ARN
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [4, 14, 15, 24, 45]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateHardenedAlbEndpoint",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessEndpoint",
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:DeleteVerifiedAccessEndpoint",
                "elasticloadbalancing:DescribeLoadBalancers",
                "acm:DescribeCertificate"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} mismatch.")
    return True

def create_alb_verified_access_endpoint(ec2_client, group_id, alb_arn, subnet_ids, sg_ids, domain, cert_arn, prefix):
    verify_account_lock()
    if len(subnet_ids) < 2:
        raise ValueError("RESILIENCE BLOCK: At least 2 subnets across distinct AZs are required for HA.")
    if not str(cert_arn).startswith("arn:aws:acm:"):
        raise ValueError("TLS BLOCK: Valid ACM SSL/TLS Certificate ARN is required for HTTPS endpoint.")
    if ":loadbalancer/app/" not in alb_arn and ":loadbalancer/net/" not in alb_arn:
        raise ValueError("TARGET BLOCK: Invalid Internal ALB/NLB ARN.")

    try:
        resp = ec2_client.create_verified_access_endpoint(
            VerifiedAccessGroupId=group_id,
            EndpointType="load-balancer",
            AttachmentType="vpc",
            DomainCertificateArn=cert_arn,
            ApplicationDomain=domain,
            EndpointDomainPrefix=prefix,
            SecurityGroupIds=sg_ids,
            LoadBalancerOptions={
                "Protocol": "https",
                "Port": 443,
                "LoadBalancerArn": alb_arn,
                "SubnetIds": subnet_ids
            },
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessEndpoint"]["VerifiedAccessEndpointId"]
    except ClientError as exc:
        raise RuntimeError(f"ALB Endpoint error: {exc.response['Error']['Message']}") from exc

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
