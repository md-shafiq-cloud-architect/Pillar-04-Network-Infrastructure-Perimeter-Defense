# Topic: Backend Security Group Origin Lock to Verified Access Endpoint SG
# Keywords/Synonyms: Security Group Ingress, Origin Lock, Block 0.0.0.0/0, AuthorizeSecurityGroupIngress
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [3, 17, 24]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "LockBackendSgToVerifiedAccess",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeVerifiedAccessEndpoints",
                "ec2:DescribeSecurityGroups",
                "ec2:AuthorizeSecurityGroupIngress",
                "ec2:RevokeSecurityGroupIngress"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} unauthorized.")
    return True

def lock_backend_sg_to_ava_endpoint(ec2_client, backend_sg_id, ava_endpoint_sg_id, app_port, cidr_check=None):
    verify_account_lock()
    if cidr_check == "0.0.0.0/0":
        raise ValueError("CIDR BLOCK: Wildcard 0.0.0.0/0 ingress is strictly prohibited on backend SGs.")
    if not str(backend_sg_id).startswith("sg-") or not str(ava_endpoint_sg_id).startswith("sg-"):
        raise ValueError("SG BLOCK: Invalid Security Group ID prefix.")

    try:
        ec2_client.authorize_security_group_ingress(
            GroupId=backend_sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": int(app_port),
                    "ToPort": int(app_port),
                    "UserIdGroupPairs": [{"GroupId": ava_endpoint_sg_id, "Description": "Verified Access Origin Only"}]
                }
            ]
        )
        return {"BackendSgId": backend_sg_id, "AllowedSourceSgId": ava_endpoint_sg_id, "Port": int(app_port)}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidPermission.Duplicate":
            return {"BackendSgId": backend_sg_id, "AllowedSourceSgId": ava_endpoint_sg_id, "Port": int(app_port)}
        raise RuntimeError(f"Failed locking SG ingress: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, backend_sg_id, ava_endpoint_sg_id, app_port):
    verify_account_lock()
    if not backend_sg_id or not ava_endpoint_sg_id:
        return False
    try:
        ec2_client.revoke_security_group_ingress(
            GroupId=backend_sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": int(app_port),
                    "ToPort": int(app_port),
                    "UserIdGroupPairs": [{"GroupId": ava_endpoint_sg_id}]
                }
            ]
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidPermission.NotFound":
            return True
        raise
