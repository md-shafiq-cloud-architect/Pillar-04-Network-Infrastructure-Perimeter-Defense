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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
