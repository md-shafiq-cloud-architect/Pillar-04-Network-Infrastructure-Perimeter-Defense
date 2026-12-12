# Topic: AWS Cloud WAN Global Core Network & Segment Isolation Policy
# Keywords/Synonyms: NetworkManager, CreateCoreNetwork, CoreNetworkPolicy, RoutingPolicy
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [1, 2]

import os
import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["networkmanager:CreateGlobalNetwork", "networkmanager:CreateCoreNetwork", "networkmanager:DeleteCoreNetwork", "networkmanager:DeleteGlobalNetwork"],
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

def provision_segmented_cloud_wan(regions, asn_range="64512-65534", nm_client=None):
    verify_account_lock()
    if len(regions) < 2:
        raise ValueError("Global Cloud WAN core network requires at least 2 edge AWS Regions")
    policy_doc = {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": [asn_range],
            "edge-locations": [{"location": r} for r in regions]
        },
        "segments": [
            {"name": "prod", "isolate-attachments": True, "require-attachment-acceptance": True},
            {"name": "shared", "isolate-attachments": False}
        ]
    }
    client = nm_client or boto3.client("networkmanager", region_name="us-west-2")
    try:
        gn = client.create_global_network(Description="Enterprise Global Network")["GlobalNetwork"]
        cn = client.create_core_network(
            GlobalNetworkId=gn["GlobalNetworkId"],
            Description="Segmented Global Core Network",
            PolicyDocument=json.dumps(policy_doc),
            ClientToken=f"cw-{uuid.uuid4()}"
        )["CoreNetwork"]
        return {"global_network_id": gn["GlobalNetworkId"], "core_network_id": cn["CoreNetworkId"]}
    except ClientError as exc:
        raise RuntimeError(f"Cloud WAN provisioning failed: {exc}") from exc

def cleanup_resources(core_network_id=None, global_network_id=None, nm_client=None):
    client = nm_client or boto3.client("networkmanager", region_name="us-west-2")
    if core_network_id:
        try:
            client.delete_core_network(CoreNetworkId=core_network_id)
        except ClientError:
            pass
    if global_network_id:
        try:
            client.delete_global_network(GlobalNetworkId=global_network_id)
        except ClientError:
            pass
    return {"status": "cleaned", "core_network_id": core_network_id}
