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
