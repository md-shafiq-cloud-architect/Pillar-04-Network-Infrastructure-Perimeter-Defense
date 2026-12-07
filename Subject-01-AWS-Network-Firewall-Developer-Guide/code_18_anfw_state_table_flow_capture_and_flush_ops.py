# Topic: Firewall 5-Tuple State Table Flow Capture & Flow Flush Guard
# Keywords/Synonyms: state-table, flow-capture, flow-flush, 5-tuple-flows, az-throttling
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [5, 29]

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
                "network-firewall:StartFlowFlush",
                "network-firewall:StartFlowCapture",
                "network-firewall:DescribeFlowOperation"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:firewall/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Rogue Account Context")
    return True

def execute_guarded_flow_flush(firewall_arn, availability_zone, flow_filters, is_firewall_owner=True, active_az_ops=0, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not is_firewall_owner:
        raise PermissionError("OWNER_BLOCK: Only the primary firewall owner can run Flow Flush operations.")
    if active_az_ops >= 1:
        raise RuntimeError("THROTTLE_BLOCK: Only 1 concurrent flow operation is allowed per Availability Zone.")
    if not flow_filters or len(flow_filters) > 20:
        raise ValueError("FILTER_BLOCK: Flow Flush requires 1 to 20 5-tuple flow filters.")
    nfw = nfw_client or boto3.client("network-firewall")
    resp = nfw.start_flow_flush(FirewallArn=firewall_arn, AvailabilityZone=availability_zone, FlowFilters=flow_filters)
    return {"flow_operation_id": resp["FlowOperationId"], "status": resp["FlowOperationStatus"]}

def cleanup_resources(sts_client=None):
    verify_account_lock(sts_client)
    return {"cleanup": "FLOW_OPERATION_IRREVERSIBLE_AUDIT_COMPLETE"}
