# Topic: Resolver DNS Firewall Walled Garden & Exfiltration Blocker
# Keywords/Synonyms: CreateFirewallRuleGroup, CreateFirewallDomainList, CreateFirewallRule, NXDOMAIN
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-04-Amazon-Route-53-Developer-Guide
# Linked Notes: Subject-04 -> Notes [60, 61, 62]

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
                "route53resolver:CreateFirewallRuleGroup",
                "route53resolver:CreateFirewallDomainList",
                "route53resolver:UpdateFirewallDomains",
                "route53resolver:CreateFirewallRule",
                "route53resolver:AssociateFirewallRuleGroup",
                "route53resolver:DisassociateFirewallRuleGroup",
                "route53resolver:DeleteFirewallRule",
                "route53resolver:DeleteFirewallRuleGroup",
                "route53resolver:DeleteFirewallDomainList"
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

def build_walled_garden_firewall(group_name, allowed_domains, vpc_id, resolver_client=None):
    verify_account_lock()
    if not allowed_domains:
        raise ValueError("Walled garden requires explicit trusted allow-list domains")
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    try:
        allow_list = client.create_firewall_domain_list(CreatorRequestId=f"al-{uuid.uuid4()}", Name=f"{group_name}-allow")["FirewallDomainList"]
        client.update_firewall_domains(FirewallDomainListId=allow_list["Id"], Operation="ADD", Domains=allowed_domains)
        deny_list = client.create_firewall_domain_list(CreatorRequestId=f"dl-{uuid.uuid4()}", Name=f"{group_name}-deny")["FirewallDomainList"]
        client.update_firewall_domains(FirewallDomainListId=deny_list["Id"], Operation="ADD", Domains=["*"])
        rg = client.create_firewall_rule_group(CreatorRequestId=f"rg-{uuid.uuid4()}", Name=group_name)["FirewallRuleGroup"]
        client.create_firewall_rule(CreatorRequestId=f"r1-{uuid.uuid4()}", FirewallRuleGroupId=rg["Id"], FirewallDomainListId=allow_list["Id"], Priority=100, Action="ALLOW", Name="allow-trusted")
        client.create_firewall_rule(CreatorRequestId=f"r2-{uuid.uuid4()}", FirewallRuleGroupId=rg["Id"], FirewallDomainListId=deny_list["Id"], Priority=200, Action="BLOCK", BlockResponse="NXDOMAIN", Name="block-all")
        assoc = client.associate_firewall_rule_group(CreatorRequestId=f"as-{uuid.uuid4()}", FirewallRuleGroupId=rg["Id"], VpcId=vpc_id, Priority=101, Name=f"{group_name}-vpc")["FirewallRuleGroupAssociation"]
        return {"rule_group_id": rg["Id"], "assoc_id": assoc["Id"], "allow_list_id": allow_list["Id"], "deny_list_id": deny_list["Id"]}
    except ClientError as exc:
        raise RuntimeError(f"DNS Firewall setup failed: {exc}") from exc

def cleanup_resources(state=None, resolver_client=None):
    client = resolver_client or boto3.client("route53resolver", region_name="us-east-1")
    if state:
        for fn in (
            lambda: client.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=state["assoc_id"]),
            lambda: client.delete_firewall_rule(FirewallRuleGroupId=state["rule_group_id"], FirewallDomainListId=state["allow_list_id"]),
            lambda: client.delete_firewall_rule(FirewallRuleGroupId=state["rule_group_id"], FirewallDomainListId=state["deny_list_id"]),
            lambda: client.delete_firewall_rule_group(FirewallRuleGroupId=state["rule_group_id"]),
            lambda: client.delete_firewall_domain_list(FirewallDomainListId=state["allow_list_id"]),
            lambda: client.delete_firewall_domain_list(FirewallDomainListId=state["deny_list_id"])
        ):
            try:
                fn()
            except ClientError:
                pass
    return {"status": "cleaned"}
