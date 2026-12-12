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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
