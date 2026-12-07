# Topic: GeoIP, URL/Domain Category & Overlapping CIDR Endpoint VPC Filter Guard
# Keywords/Synonyms: geoip, aws-url-category, aws-domain-category, aws-firewall-endpoint-vpc, overlapping-cidr
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [4, 10, 12, 13]

import os
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["network-firewall:DescribeRuleGroup", "sts:GetCallerIdentity"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account ID mismatch")
    return True

def validate_advanced_suricata_filters(rule_str, tls_inspection_enabled=False, is_tgw_firewall=False):
    if "aws_url_category" in rule_str and not tls_inspection_enabled:
        raise ValueError("TLS_BLOCK: aws_url_category requires active TLS Inspection to inspect full URL paths.")
    if ("aws_url_category" in rule_str or "aws_domain_category" in rule_str) and "geoip:" in rule_str:
        raise ValueError("SYNTAX_BLOCK: Category filtering and geoip cannot be combined in the same Suricata rule.")
    if "aws_firewall_endpoint_vpc:" in rule_str and is_tgw_firewall:
        raise ValueError("TGW_BLOCK: aws_firewall_endpoint_vpc is unsupported on Transit Gateway-attached firewalls.")
    return {"advanced_filters": "VERIFIED"}

def cleanup_resources(sts_client=None):
    verify_account_lock(sts_client)
    return {"cleanup": "FILTER_VALIDATOR_STATELESS_CLEAN"}
