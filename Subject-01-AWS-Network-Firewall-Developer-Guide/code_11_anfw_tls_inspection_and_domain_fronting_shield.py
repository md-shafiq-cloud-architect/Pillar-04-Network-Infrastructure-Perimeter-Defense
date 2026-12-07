# Topic: TLS 1.2/1.3 Inspection, Subordinate CA & Domain Fronting Shield
# Keywords/Synonyms: tls-inspection, domain-fronting, session-holding, ocsp-revocation, subordinate-ca
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-01-AWS-Network-Firewall-Developer-Guide
# Linked Notes: Subject-01 -> Notes [4, 17, 18, 19, 27, 28]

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
                "network-firewall:CreateTLSInspectionConfiguration",
                "network-firewall:DeleteTLSInspectionConfiguration",
                "acm:DescribeCertificate"
            ],
            "Resource": f"arn:aws:network-firewall:*:{EXPECTED_ACCOUNT_ID}:tls-configuration/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    if sts.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("BLOCKED: Account verification failed")
    return True

def validate_tls_inspection_and_fronting_defense(tls_cfg, has_cross_account_vpce=False, sni_domains=None, http_host_domains=None):
    if has_cross_account_vpce:
        raise ValueError("TLS_BLOCK: TLS Inspection cannot run on firewalls with cross-account VPC endpoint associations.")
    server_certs = tls_cfg.get("ServerCertificates", [])
    if len(server_certs) > 10:
        raise ValueError("QUOTA_BLOCK: Maximum 10 server certificates allowed per TLS Inspection configuration.")
    rev_action = tls_cfg.get("CheckCertificateRevocationStatus", {}).get("RevokedStatusAction", "DROP")
    if rev_action == "PASS":
        raise ValueError("SECURITY_BLOCK: Revoked certificates must be set to DROP or REJECT, never PASS.")
    if set(sni_domains or []) != set(http_host_domains or []):
        raise ValueError("FRONTING_BLOCK: Paired TLS SNI and HTTP Host rules must match to prevent Domain Fronting.")
    return {"tls_inspection": "VERIFIED", "revocation_action": rev_action}

def cleanup_resources(tls_config_name, nfw_client=None, sts_client=None):
    verify_account_lock(sts_client)
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        nfw.delete_tls_inspection_configuration(TLSInspectionConfigurationName=tls_config_name)
        return {"cleanup": "TLS_CONFIG_DELETED", "name": tls_config_name}
    except ClientError:
        return {"cleanup": "ALREADY_CLEAN"}
