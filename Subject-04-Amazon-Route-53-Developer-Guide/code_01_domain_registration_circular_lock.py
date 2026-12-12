# Topic: Route 53 Domain Registration & Root Circular Dependency Lock
# Keywords/Synonyms: Route53Domains, RegisterDomain, TransferLock, RootEmailGuard
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [2, 3, 4, 83]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["route53domains:RegisterDomain", "route53domains:EnableDomainTransferLock", "route53:CreateHostedZone"],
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

def register_hardened_domain(domain_name, root_email, contact, r53_domains=None):
    verify_account_lock()
    if not domain_name or "." not in domain_name:
        raise ValueError("Invalid domain name format")
    if root_email.lower().endswith("@" + domain_name.lower()):
        raise ValueError("Circular dependency: Root email cannot match registered domain")
    client = r53_domains or boto3.client("route53domains", region_name="us-east-1")
    try:
        avail = client.check_domain_availability(DomainName=domain_name)
        if avail.get("Availability") != "AVAILABLE":
            raise ValueError(f"Domain unavailable: {domain_name}")
        resp = client.register_domain(
            DomainName=domain_name,
            DurationInYears=1,
            AutoRenew=True,
            AdminContact=contact,
            RegistrantContact=contact,
            TechContact=contact,
            PrivacyProtectAdminContact=True,
            PrivacyProtectRegistrantContact=True,
            PrivacyProtectTechContact=True
        )
        client.enable_domain_transfer_lock(DomainName=domain_name)
        return resp.get("OperationId")
    except ClientError as exc:
        raise RuntimeError(f"Domain registration failed: {exc}") from exc

def cleanup_resources(domain_name=None, r53_domains=None):
    client = r53_domains or boto3.client("route53domains", region_name="us-east-1")
    if domain_name:
        try:
            client.disable_domain_auto_renew(DomainName=domain_name)
        except ClientError:
            pass
    return {"status": "cleaned", "domain": domain_name}
