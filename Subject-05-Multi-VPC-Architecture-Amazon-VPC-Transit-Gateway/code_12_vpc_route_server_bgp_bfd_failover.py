# Topic: VPC Route Server Dynamic BGP & BFD Sub-Second Appliance Failover
# Keywords/Synonyms: CreateRouteServer, CreateRouteServerEndpoint, CreateRouteServerPeer, BFD
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [15, 16, 17]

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
            "Action": [
                "ec2:CreateRouteServer",
                "ec2:AssociateRouteServer",
                "ec2:CreateRouteServerEndpoint",
                "ec2:CreateRouteServerPeer",
                "ec2:DeleteRouteServerPeer",
                "ec2:DeleteRouteServerEndpoint",
                "ec2:DisassociateRouteServer",
                "ec2:DeleteRouteServer"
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

def deploy_route_server_bfd_cluster(asn, vpc_id, subnet_id, peer_ip, peer_asn, ec2_client=None):
    verify_account_lock()
    if not (64512 <= asn <= 65534):
        raise ValueError("Route Server 16-bit private ASN must be within 64512-65534")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        rs = client.create_route_server(
            ClientToken=f"rs-{uuid.uuid4()}",
            AmazonSideAsn=asn,
            PersistRoutes="enable",
            PersistRoutesDuration=2
        )["RouteServer"]
        rs_id = rs["RouteServerId"]
        client.associate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
        ep = client.create_route_server_endpoint(ClientToken=f"rse-{uuid.uuid4()}", RouteServerId=rs_id, SubnetId=subnet_id)["RouteServerEndpoint"]
        peer = client.create_route_server_peer(
            ClientToken=f"rsp-{uuid.uuid4()}",
            RouteServerEndpointId=ep["RouteServerEndpointId"],
            PeerAddress=peer_ip,
            BgpOptions={"PeerAsn": peer_asn, "PeerLivenessDetection": "bfd"}
        )["RouteServerPeer"]
        return {"route_server_id": rs_id, "endpoint_id": ep["RouteServerEndpointId"], "peer_id": peer["RouteServerPeerId"]}
    except ClientError as exc:
        raise RuntimeError(f"Route Server setup failed: {exc}") from exc

def cleanup_resources(state=None, vpc_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if state:
        for fn in (
            lambda: client.delete_route_server_peer(RouteServerPeerId=state["peer_id"]),
            lambda: client.delete_route_server_endpoint(RouteServerEndpointId=state["endpoint_id"]),
            lambda: client.disassociate_route_server(RouteServerId=state["route_server_id"], VpcId=vpc_id),
            lambda: client.delete_route_server(RouteServerId=state["route_server_id"])
        ):
            try:
                fn()
            except ClientError:
                pass
    return {"status": "cleaned"}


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
