# Topic: ECS & EKS Container Associations & Pod IP Tracking Guard
# Keywords/Synonyms: container-associations, ecs-awsvpc, eks-disable-snat, pod-ip-tracking
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [11, 19, 20, 29]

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
                "network-firewall:CreateContainerAssociation",
                "network-firewall:DeleteContainerAssociation",
                "ecs:DescribeTaskDefinition"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account ID mismatch")
    return True

def validate_container_association_spec(orchestrator, associations_count, has_ip_sets=False, ecs_network_mode="awsvpc", eks_snat_disabled=True):
    if has_ip_sets:
        raise ValueError("CONFLICT_BLOCK: Rule group cannot mix static IP sets with Container Associations.")
    if associations_count > 30:
        raise ValueError("QUOTA_BLOCK: Maximum 30 Container Associations allowed per rule group.")
    if orchestrator == "ECS" and ecs_network_mode != "awsvpc":
        raise ValueError("ECS_BLOCK: ECS Container Associations strictly require awsvpc network mode.")
    if orchestrator == "EKS" and not eks_snat_disabled:
        raise ValueError("EKS_BLOCK: EKS VPC CNI must disable SNAT so firewall sees real pod source IPs.")
    return {"orchestrator": orchestrator, "associations": associations_count, "verified": True}

def cleanup_resources(assoc_arn=None, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not assoc_arn:
        return {"cleanup": "NO_ASSOCIATION_SPECIFIED"}
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_container_association(ContainerAssociationArn=assoc_arn)
        return {"cleanup": "CONTAINER_ASSOC_DELETED", "arn": assoc_arn}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
