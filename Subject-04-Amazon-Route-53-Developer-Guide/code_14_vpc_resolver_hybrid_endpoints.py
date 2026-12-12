# Topic: VPC Resolver Hybrid Inbound & Outbound Endpoints with DoH/DoH-FIPS
# Keywords/Synonyms: CreateResolverEndpoint, DoH, DoHFIPS, InboundOutboundEndpoint
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [38, 39, 83]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53resolver:CreateResolverEndpoint", "route53resolver:DeleteResolverEndpoint", "ec2:CreateNetworkInterface"],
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

def create_encrypted_resolver_endpoint(name, sg_ids, ip_addresses, direction="INBOUND", protocols=None, resolver_client=None):
    verify_account_lock()
    protocols = protocols or ["DoH-FIPS"]
    if len(ip_addresses) < 2:
        raise ValueError("High availability requires at least 2 IP addresses across distinct AZs")
    if direction == "OUTBOUND" and "DoH-FIPS" in protocols:
        raise ValueError("DoH-FIPS is only supported on INBOUND resolver endpoints")
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    try:
        resp = client.create_resolver_endpoint(
            CreatorRequestId=f"ep-{uuid.uuid4()}",
            Name=name,
            SecurityGroupIds=sg_ids,
            Direction=direction,
            IpAddresses=ip_addresses,
            Protocols=protocols
        )
        return resp["ResolverEndpoint"]["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Resolver endpoint creation failed: {exc}") from exc

def cleanup_resources(endpoint_id=None, resolver_client=None):
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    if endpoint_id:
        try:
            client.delete_resolver_endpoint(ResolverEndpointId=endpoint_id)
        except ClientError:
            pass
    return {"status": "cleaned", "endpoint_id": endpoint_id}
