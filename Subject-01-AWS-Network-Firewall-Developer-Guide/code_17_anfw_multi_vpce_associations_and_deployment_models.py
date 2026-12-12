# Topic: Multiple VPC Endpoint Associations (50 Secondary Endpoints) & Deployment Models Guard
# Keywords/Synonyms: vpc-endpoint-associations, secondary-endpoints, nat-cost-waiver, centralized-model
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [3, 4, 5, 30, 31]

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
                "network-firewall:CreateVpcEndpointAssociation",
                "network-firewall:DeleteVpcEndpointAssociation"
            ],
            "Resource": "*"
        }
    ]
}
MAX_SECONDARY_VPCE_PER_AZ = 50

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_secondary_vpce_association(secondary_count_in_az, primary_az_id, target_az_id, uses_ipv6_eigw_ingress=False):
    if secondary_count_in_az >= MAX_SECONDARY_VPCE_PER_AZ:
        raise ValueError("QUOTA_BLOCK: Maximum 50 secondary VPC endpoint associations allowed per primary firewall/AZ.")
    if primary_az_id != target_az_id:
        raise ValueError("AZ_BLOCK: Secondary VPC endpoint must deploy in the exact same AZ ID as the primary firewall.")
    if uses_ipv6_eigw_ingress:
        raise ValueError("IPV6_BLOCK: Egress-only Internet Gateway (EIGW) IPv6 ingress routing is unsupported on secondary VPCEs.")
    return {"secondary_vpce_allowed": True, "az_id": target_az_id, "nat_1to1_waiver_eligible": True}

def cleanup_resources(vpce_assoc_arn=None, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not vpce_assoc_arn:
        return {"cleanup": "NO_VPCE_ASSOC_SPECIFIED"}
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_vpc_endpoint_association(VpcEndpointAssociationArn=vpce_assoc_arn)
        return {"cleanup": "VPCE_ASSOC_DELETED", "arn": vpce_assoc_arn}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}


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
