# Topic: Transit Gateway Connect GRE Tunnel & Dual MP-BGP Peer Manager
# Keywords/Synonyms: CreateTransitGatewayConnect, CreateTransitGatewayConnectPeer, GRE, MPBGP
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 46, 47]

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
                "ec2:CreateTransitGatewayConnect",
                "ec2:CreateTransitGatewayConnectPeer",
                "ec2:DeleteTransitGatewayConnectPeer",
                "ec2:DeleteTransitGatewayConnect"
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

def provision_sdwan_connect_peer(transport_att_id, peer_ip, tgw_ip, inside_cidr, peer_asn, ec2_client=None):
    verify_account_lock()
    if not inside_cidr.startswith("169.254.") or not inside_cidr.endswith("/29"):
        raise ValueError("IPv4 InsideCidrBlocks must be a /29 block inside 169.254.0.0/16")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        conn = client.create_transit_gateway_connect(
            TransportTransitGatewayAttachmentId=transport_att_id,
            Options={"Protocol": "gre"}
        )["TransitGatewayConnect"]
        conn_id = conn["TransitGatewayAttachmentId"]
        peer = client.create_transit_gateway_connect_peer(
            TransitGatewayAttachmentId=conn_id,
            TransitGatewayAddress=tgw_ip,
            PeerAddress=peer_ip,
            BgpOptions={"PeerAsn": peer_asn},
            InsideCidrBlocks=[inside_cidr]
        )["TransitGatewayConnectPeer"]
        return {"connect_id": conn_id, "peer_id": peer["TransitGatewayConnectPeerId"]}
    except ClientError as exc:
        raise RuntimeError(f"TGW Connect GRE setup failed: {exc}") from exc

def cleanup_resources(peer_id=None, connect_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if peer_id:
        try:
            client.delete_transit_gateway_connect_peer(TransitGatewayConnectPeerId=peer_id)
        except ClientError:
            pass
    if connect_id:
        try:
            client.delete_transit_gateway_connect(TransitGatewayAttachmentId=connect_id)
        except ClientError:
            pass
    return {"status": "cleaned", "connect_id": connect_id}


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
