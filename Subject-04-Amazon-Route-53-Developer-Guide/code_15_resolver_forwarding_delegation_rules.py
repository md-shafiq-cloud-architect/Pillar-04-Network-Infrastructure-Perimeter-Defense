# Topic: VPC Resolver Conditional Forwarding & Outbound Delegation Rules
# Keywords/Synonyms: CreateResolverRule, AssociateResolverRule, ConditionalForwarding, RAMShare
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [39, 40, 83]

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
            "Action": ["route53resolver:CreateResolverRule", "route53resolver:AssociateResolverRule", "route53resolver:DisassociateResolverRule", "route53resolver:DeleteResolverRule"],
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

def deploy_conditional_forwarding_rule(rule_name, domain_name, endpoint_id, target_ips, vpc_id, resolver_client=None):
    verify_account_lock()
    if domain_name.strip() == ".":
        raise ValueError("Wildcard dot (.) root forwarding rule requires explicit override approval")
    if not target_ips or not endpoint_id:
        raise ValueError("Outbound ResolverEndpointId and TargetIps are required")
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    try:
        rule = client.create_resolver_rule(
            CreatorRequestId=f"rule-{uuid.uuid4()}",
            Name=rule_name,
            RuleType="FORWARD",
            DomainName=domain_name,
            TargetIps=target_ips,
            ResolverEndpointId=endpoint_id
        )["ResolverRule"]
        client.associate_resolver_rule(ResolverRuleId=rule["Id"], Name=f"assoc-{rule_name}", VPCId=vpc_id)
        return rule["Id"]
    except ClientError as exc:
        raise RuntimeError(f"Forwarding rule failed: {exc}") from exc

def cleanup_resources(rule_id=None, vpc_id=None, resolver_client=None):
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    if rule_id and vpc_id:
        try:
            client.disassociate_resolver_rule(ResolverRuleId=rule_id, VPCId=vpc_id)
        except ClientError:
            pass
    if rule_id:
        try:
            client.delete_resolver_rule(ResolverRuleId=rule_id)
        except ClientError:
            pass
    return {"status": "cleaned", "rule_id": rule_id}
