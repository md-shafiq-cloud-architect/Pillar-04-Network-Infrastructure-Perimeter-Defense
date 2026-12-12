# Topic: VPC Flow Logs v12 Parquet Forensics & Confused Deputy Guard
# Keywords/Synonyms: CreateFlowLogs, Parquet, HiveCompatiblePrefix, RejectReason, EncryptionStatus
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [23, 24, 25, 26]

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
            "Action": ["ec2:CreateFlowLogs", "ec2:DeleteFlowLogs", "logs:CreateLogDelivery"],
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

def enable_forensic_s3_flow_logs(vpc_ids, s3_bucket_arn, ec2_client=None):
    verify_account_lock()
    if len(vpc_ids) > 25:
        raise ValueError("CreateFlowLogs supports maximum 25 resource IDs per call")
    if "/AWSLogs" in s3_bucket_arn:
        raise ValueError("Do not include reserved AWSLogs subfolder in S3 destination ARN")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    log_fmt = "${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${pkt-srcaddr} ${pkt-dstaddr} ${action} ${reject-reason} ${encryption-status}"
    try:
        resp = client.create_flow_logs(
            ClientToken=f"fl-{uuid.uuid4()}",
            ResourceIds=vpc_ids,
            ResourceType="VPC",
            TrafficType="ALL",
            LogDestinationType="s3",
            LogDestination=s3_bucket_arn,
            LogFormat=log_fmt,
            MaxAggregationInterval=60,
            DestinationOptions={"FileFormat": "parquet", "HiveCompatiblePartitions": True, "PerHourPartition": True}
        )
        return resp["FlowLogIds"]
    except ClientError as exc:
        raise RuntimeError(f"Flow logs creation failed: {exc}") from exc

def cleanup_resources(flow_log_ids=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if flow_log_ids:
        try:
            client.delete_flow_logs(FlowLogIds=flow_log_ids)
        except ClientError:
            pass
    return {"status": "cleaned", "flow_log_ids": flow_log_ids}
