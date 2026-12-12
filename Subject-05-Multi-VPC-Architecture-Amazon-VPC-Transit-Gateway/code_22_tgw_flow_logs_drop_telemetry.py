# Topic: Transit Gateway Flow Logs Packet Drop & Blackhole Telemetry
# Keywords/Synonyms: TransitGatewayFlowLogs, PacketsLostBlackhole, PacketsLostNoRoute, Parquet
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-05-Multi-VPC-Architecture-Amazon-VPC-Transit-Gateway
# Linked Notes: Subject-05 -> Notes [52, 53, 54]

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

def enable_tgw_drop_telemetry(tgw_ids, s3_dest_arn, traffic_type=None, ec2_client=None):
    verify_account_lock()
    if traffic_type is not None:
        raise ValueError("Transit Gateway Flow Logs forbid TrafficType parameter (captures ALL)")
    if len(tgw_ids) > 25:
        raise ValueError("Maximum 25 Transit Gateway IDs allowed per CreateFlowLogs call")
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    fmt = "${version} ${tgw-id} ${tgw-attachment-id} ${srcaddr} ${dstaddr} ${packets-lost-no-route} ${packets-lost-blackhole}"
    try:
        resp = client.create_flow_logs(
            ClientToken=f"tgwfl-{uuid.uuid4()}",
            ResourceIds=tgw_ids,
            ResourceType="TransitGateway",
            LogDestinationType="s3",
            LogDestination=s3_dest_arn,
            LogFormat=fmt,
            MaxAggregationInterval=60,
            DestinationOptions={"FileFormat": "parquet", "HiveCompatiblePartitions": True, "PerHourPartition": True}
        )
        return resp["FlowLogIds"]
    except ClientError as exc:
        raise RuntimeError(f"TGW flow logs setup failed: {exc}") from exc

def cleanup_resources(flow_log_ids=None, ec2_client=None):
    client = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if flow_log_ids:
        try:
            client.delete_flow_logs(FlowLogIds=flow_log_ids)
        except ClientError:
            pass
    return {"status": "cleaned", "flow_log_ids": flow_log_ids}
