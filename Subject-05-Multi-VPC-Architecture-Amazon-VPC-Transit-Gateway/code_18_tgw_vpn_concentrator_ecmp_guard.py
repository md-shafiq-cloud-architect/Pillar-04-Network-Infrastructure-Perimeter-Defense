# Topic: Transit Gateway VPN Concentrator & BGP ECMP Multi-Site Aggregation
# Keywords/Synonyms: CreateVpnConcentrator, CreateVpnConnection, VpnConcentrator, BGPOnly
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [2, 45, 46, 55]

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
                "ec2:CreateVpnConcentrator",
                "ec2:CreateVpnConnection",
                "ec2:DeleteVpnConnection",
                "ec2:DeleteVpnConcentrator"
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

def deploy_vpn_concentrator_branch(tgw_id, cgw_id, static_routes_only=False, ec2_client=None):
    verify_account_lock()
    if static_routes_only:
        raise ValueError("VPN Concentrator strictly requires dynamic BGP (StaticRoutesOnly=False)")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        conc = client.create_vpn_concentrator(Type="ipsec.1", TransitGatewayId=tgw_id)["VpnConcentrator"]
        conc_id = conc["VpnConcentratorId"]
        vpn = client.create_vpn_connection(
            CustomerGatewayId=cgw_id,
            Type="ipsec.1",
            VpnConcentratorId=conc_id,
            Options={"StaticRoutesOnly": False}
        )["VpnConnection"]
        return {"concentrator_id": conc_id, "vpn_id": vpn["VpnConnectionId"]}
    except ClientError as exc:
        raise RuntimeError(f"VPN Concentrator branch failed: {exc}") from exc

def cleanup_resources(vpn_id=None, concentrator_id=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if vpn_id:
        try:
            client.delete_vpn_connection(VpnConnectionId=vpn_id)
        except ClientError:
            pass
    if concentrator_id:
        try:
            client.delete_vpn_concentrator(VpnConcentratorId=concentrator_id)
        except ClientError:
            pass
    return {"status": "cleaned", "concentrator_id": concentrator_id}
