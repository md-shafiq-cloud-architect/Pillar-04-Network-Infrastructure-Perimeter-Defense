# Topic: Resolver DNS Query Logging, CloudWatch Blocked Alarm & EventBridge Guard
# Keywords/Synonyms: CreateResolverQueryLogConfig, AssociateResolverQueryLogConfig, OCSF, ASFF
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [67, 68, 78, 79, 80]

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
                "route53resolver:CreateResolverQueryLogConfig",
                "route53resolver:AssociateResolverQueryLogConfig",
                "route53resolver:DisassociateResolverQueryLogConfig",
                "route53resolver:DeleteResolverQueryLogConfig"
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

def enable_vpc_dns_query_logging(config_name, destination_arn, vpc_id, resolver_client=None):
    verify_account_lock()
    if not destination_arn.startswith("arn:aws:"):
        raise ValueError("Valid S3, CloudWatch Logs, or Firehose ARN required")
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    try:
        cfg = client.create_resolver_query_log_config(
            Name=config_name,
            DestinationArn=destination_arn,
            CreatorRequestId=f"qlog-{uuid.uuid4()}"
        )["ResolverQueryLogConfig"]
        assoc = client.associate_resolver_query_log_config(
            ResolverQueryLogConfigId=cfg["Id"],
            ResourceId=vpc_id
        )["ResolverQueryLogConfigAssociation"]
        return {"config_id": cfg["Id"], "assoc_id": assoc["Id"]}
    except ClientError as exc:
        raise RuntimeError(f"Query logging setup failed: {exc}") from exc

def cleanup_resources(config_id=None, vpc_id=None, resolver_client=None):
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    if config_id and vpc_id:
        try:
            client.disassociate_resolver_query_log_config(ResolverQueryLogConfigId=config_id, ResourceId=vpc_id)
        except ClientError:
            pass
    if config_id:
        try:
            client.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
        except ClientError:
            pass
    return {"status": "cleaned", "config_id": config_id}
