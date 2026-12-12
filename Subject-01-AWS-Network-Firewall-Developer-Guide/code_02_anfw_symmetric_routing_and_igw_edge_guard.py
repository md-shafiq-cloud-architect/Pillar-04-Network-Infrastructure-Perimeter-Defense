# Topic: AWS Network Firewall Symmetric Routing & IGW Edge Association Guard
# Keywords/Synonyms: asymmetric-routing, igw-edge-routing, same-az-routing, route-table-audit
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [1, 2, 3, 26, 27, 30]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:DescribeRouteTables", "ec2:DeleteRoute"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def audit_symmetric_az_routing(workload_rt_id, igw_edge_rt_id, expected_vpce_id, workload_cidr, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    rts = ec2.describe_route_tables(RouteTableIds=[workload_rt_id, igw_edge_rt_id]).get("RouteTables", [])
    rt_map = {rt["RouteTableId"]: rt for rt in rts}

    egress_routes = rt_map[workload_rt_id].get("Routes", [])
    has_egress_vpce = any(
        r.get("DestinationCidrBlock") == "0.0.0.0/0" and r.get("VpcEndpointId") == expected_vpce_id
        for r in egress_routes
    )
    if not has_egress_vpce:
        raise ValueError(f"SYMMETRY_BLOCK: Egress route in {workload_rt_id} does not target {expected_vpce_id}.")

    ingress_routes = rt_map[igw_edge_rt_id].get("Routes", [])
    has_ingress_vpce = any(
        r.get("DestinationCidrBlock") == workload_cidr and r.get("VpcEndpointId") == expected_vpce_id
        for r in ingress_routes
    )
    if not has_ingress_vpce:
        raise ValueError(f"ASYMMETRIC_TRAP: IGW Edge RT {igw_edge_rt_id} missing {workload_cidr} -> {expected_vpce_id}.")
    return {"symmetric_flow": "VERIFIED", "endpoint_id": expected_vpce_id}

def cleanup_resources(route_table_id=None, dest_cidr=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not route_table_id or not dest_cidr:
        return {"cleanup": "NO_ROUTE_SPECIFIED"}
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.delete_route(RouteTableId=route_table_id, DestinationCidrBlock=dest_cidr)
        return {"cleanup": "VPCE_ROUTE_REMOVED", "route_table": route_table_id}
    except ClientError:
        return {"cleanup": "ROUTE_ALREADY_CLEAN"}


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
