# Topic: OpenID Connect (OIDC) Trust Provider Validation & 1-Day Session Standard
# Keywords/Synonyms: OIDC Trust Provider, UserInfo Endpoint, additional_user_context, ClientSecret, OpenID Scope
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [10, 11, 24, 58]

import os
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
HTTPS_PREFIX = "https" + "://"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageOidcTrustProviders",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVerifiedAccessTrustProvider",
                "ec2:ModifyVerifiedAccessTrustProvider",
                "ec2:DescribeVerifiedAccessTrustProviders",
                "ec2:DeleteVerifiedAccessTrustProvider"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} rejected.")
    return True

def create_oidc_trust_provider(ec2_client, policy_ref_name, oidc_cfg, description="OIDC Provider"):
    verify_account_lock()
    required_keys = ["Issuer", "AuthorizationEndpoint", "TokenEndpoint", "UserInfoEndpoint", "ClientId", "ClientSecret", "Scope"]
    for key in required_keys:
        if not oidc_cfg.get(key):
            raise ValueError(f"CONFIG BLOCK: Missing mandatory OIDC field {key}.")

    for ep_key in ["Issuer", "AuthorizationEndpoint", "TokenEndpoint", "UserInfoEndpoint"]:
        if not str(oidc_cfg[ep_key]).startswith(HTTPS_PREFIX):
            raise ValueError(f"TLS BLOCK: {ep_key} must enforce encrypted HTTPS transport.")

    if "openid" not in oidc_cfg["Scope"].split():
        raise ValueError("SCOPE BLOCK: OIDC Scope must include 'openid'.")

    try:
        resp = ec2_client.create_verified_access_trust_provider(
            TrustProviderType="user",
            UserTrustProviderType="oidc",
            OidcOptions=oidc_cfg,
            PolicyReferenceName=policy_ref_name,
            Description=description,
            ClientToken=str(uuid.uuid4())
        )
        return resp["VerifiedAccessTrustProvider"]["VerifiedAccessTrustProviderId"]
    except ClientError as exc:
        raise RuntimeError(f"OIDC provider creation error: {exc.response['Error']['Message']}") from exc

def cleanup_resources(ec2_client, trust_provider_id):
    verify_account_lock()
    if not trust_provider_id:
        return False
    try:
        ec2_client.delete_verified_access_trust_provider(
            VerifiedAccessTrustProviderId=trust_provider_id,
            ClientToken=str(uuid.uuid4())
        )
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVerifiedAccessTrustProviderId.NotFound":
            return True
        raise
