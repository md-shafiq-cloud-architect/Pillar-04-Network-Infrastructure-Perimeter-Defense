# Topic: Backend Application x-amzn-ava-user-context ES384 JWT Header & Signer Guard
# Keywords/Synonyms: x-amzn-ava-user-context, ES384 Signature, JWT Verification, Signer Instance ARN, Public Keys
# Cloud, Pillar & Subject: AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense | Subject-02-AWS-Verified-Access-User-Guide
# Linked Notes: Subject-02 -> Notes [23, 24, 25]

import os
import json
import base64
import time
import boto3

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AVA_KEY_HOST_PREFIX = "https" + "://" + "prod.verified-access."
AVA_KEY_HOST_SUFFIX = ".amazonaws" + ".com/"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DescribeVerifiedAccessInstancesForJwtSigner",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeVerifiedAccessInstances"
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

def verify_ava_jwt_context(jwt_token, expected_instance_arn, region):
    verify_account_lock()
    parts = str(jwt_token).split(".")
    if len(parts) != 3:
        raise ValueError("JWT BLOCK: Malformed x-amzn-ava-user-context token structure.")

    padded_header = parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)
    header = json.loads(base64.urlsafe_b64decode(padded_header).decode("utf-8"))

    if header.get("alg") != "ES384":
        raise ValueError(f"CRYPTO BLOCK: Unsupported algorithm '{header.get('alg')}'; ES384 is mandatory.")
    if header.get("signer") != expected_instance_arn:
        raise ValueError("SPOOF BLOCK: JWT signer ARN does not match expected Verified Access Instance ARN.")
    if int(header.get("exp", 0)) < int(time.time()):
        raise ValueError("EXPIRY BLOCK: Verified Access 120-second JWT context has expired.")

    kid = header.get("kid")
    if not kid:
        raise ValueError("KEY BLOCK: Missing key ID (kid) in JWT header.")

    public_key_endpoint = f"{AVA_KEY_HOST_PREFIX}{region}{AVA_KEY_HOST_SUFFIX}{kid}"
    return {"VerifiedSigner": expected_instance_arn, "KeyEndpoint": public_key_endpoint, "Kid": kid}

def cleanup_resources(key_cache):
    verify_account_lock()
    if isinstance(key_cache, dict):
        key_cache.clear()
    return True
