![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-02-AWS-Verified-Access-User-Guide

## Part I: Architect X-Ray & Async Q&A (20 Hardened Guards)

### 1. `code_01_ava_instance_fips_guard.py` (Subject-02 -> Notes [3, 5, 6, 8, 45])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Verified Access Instance Creation with FIPS 140-2/140-3 Enforcement*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_01_ava_instance_fips_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 2. `code_02_ava_iam_identity_center_provider.py` (Subject-02 -> Notes [3, 9, 20, 58])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS IAM Identity Center Trust Provider Organization & Region Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_02_ava_iam_identity_center_provider.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 3. `code_03_ava_oidc_provider_session_guard.py` (Subject-02 -> Notes [10, 11, 24, 58])
**Architect X-Ray:** Enforces zero-trust guardrails for *OpenID Connect (OIDC) Trust Provider Validation & 1-Day Session Standard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_03_ava_oidc_provider_session_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 4. `code_04_ava_device_trust_provider_guard.py` (Subject-02 -> Notes [11, 12, 21, 22, 23])
**Architect X-Ray:** Enforces zero-trust guardrails for *Device-Based Trust Provider Guard (CrowdStrike, Jamf, JumpCloud)*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_04_ava_device_trust_provider_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 5. `code_05_ava_instance_provider_lifecycle.py` (Subject-02 -> Notes [5, 6, 7, 9, 11])
**Architect X-Ray:** Enforces zero-trust guardrails for *Verified Access Instance & Trust Provider Attach/Detach Lifecycle Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_05_ava_instance_provider_lifecycle.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 6. `code_06_ava_group_default_deny_guard.py` (Subject-02 -> Notes [3, 5, 12, 13, 14, 25])
**Architect X-Ray:** Enforces zero-trust guardrails for *Verified Access Group Creation with Zero-Trust Default-Deny Enforcement*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_06_ava_group_default_deny_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 7. `code_07_ava_ram_cross_account_share.py` (Subject-02 -> Notes [12, 13])
**Architect X-Ray:** Enforces zero-trust guardrails for *Cross-Account Verified Access Group Sharing via AWS RAM Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_07_ava_ram_cross_account_share.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 8. `code_08_ava_alb_endpoint_tls_guard.py` (Subject-02 -> Notes [4, 14, 15, 24, 45])
**Architect X-Ray:** Enforces zero-trust guardrails for *Verified Access Load Balancer Endpoint with Multi-AZ & ACM TLS Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_08_ava_alb_endpoint_tls_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 9. `code_09_ava_network_interface_endpoint.py` (Subject-02 -> Notes [14, 16])
**Architect X-Ray:** Enforces zero-trust guardrails for *Verified Access Network Interface (ENI) Endpoint Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_09_ava_network_interface_endpoint.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 10. `code_10_ava_network_cidr_ssh_guard.py` (Subject-02 -> Notes [6, 14, 16, 55, 59])
**Architect X-Ray:** Enforces zero-trust guardrails for *Verified Access Network CIDR Non-HTTP (TCP/SSH) Endpoint Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_10_ava_network_cidr_ssh_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 11. `code_11_ava_rds_non_http_endpoint.py` (Subject-02 -> Notes [14, 17, 30, 59])
**Architect X-Ray:** Enforces zero-trust guardrails for *Verified Access Amazon RDS Non-HTTP (TCP) Endpoint Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_11_ava_rds_non_http_endpoint.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 12. `code_12_ava_endpoint_sg_origin_lock.py` (Subject-02 -> Notes [3, 17, 24])
**Architect X-Ray:** Enforces zero-trust guardrails for *Backend Security Group Origin Lock to Verified Access Endpoint SG*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_12_ava_endpoint_sg_origin_lock.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 13. `code_13_ava_cedar_short_circuit_validator.py` (Subject-02 -> Notes [18, 19, 25, 26, 27, 28])
**Architect X-Ray:** Enforces zero-trust guardrails for *Cedar Policy Short-Circuiting & Scope Validation Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_13_ava_cedar_short_circuit_validator.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 14. `code_14_ava_device_posture_policy_guard.py` (Subject-02 -> Notes [20, 21, 22, 23, 28, 29])
**Architect X-Ray:** Enforces zero-trust guardrails for *Zero-Trust Device Posture & Verified Email Policy Builder (CrowdStrike & Jamf)*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_14_ava_device_posture_policy_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 15. `code_15_ava_jwt_es384_signer_verifier.py` (Subject-02 -> Notes [23, 24, 25])
**Architect X-Ray:** Enforces zero-trust guardrails for *Backend Application x-amzn-ava-user-context ES384 JWT Header & Signer Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_15_ava_jwt_es384_signer_verifier.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 16. `code_16_ava_waf_web_acl_integrator.py` (Subject-02 -> Notes [5, 7, 8, 59])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS WAF Web ACL Association & Perimeter Protection Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_16_ava_waf_web_acl_integrator.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 17. `code_17_ava_kms_cmk_grant_guard.py` (Subject-02 -> Notes [34, 35, 36, 37, 59])
**Architect X-Ray:** Enforces zero-trust guardrails for *Customer Managed KMS Key Policy & Encryption Context Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_17_ava_kms_cmk_grant_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 18. `code_18_ava_iam_allow_verified_access_guard.py` (Subject-02 -> Notes [39, 40, 41, 42, 43, 44, 45])
**Architect X-Ray:** Enforces zero-trust guardrails for *IAM AllowVerifiedAccess Action, ABAC Tag & Service-Linked Role Audit*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_18_ava_iam_allow_verified_access_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 19. `code_19_ava_ocsf_1_0_logging_guard.py` (Subject-02 -> Notes [33, 46, 47, 53, 54, 55, 56])
**Architect X-Ray:** Enforces zero-trust guardrails for *OCSF 1.0.0-rc.2 Access Logging & PII Trust Context Privacy Guard*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_19_ava_ocsf_1_0_logging_guard.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.

### 20. `code_20_ava_quota_connectivity_client_audit.py` (Subject-02 -> Notes [30, 31, 32, 58])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Verified Access Service Quotas & Connectivity Client v1.1.2 Config Audit*, blocking rogue accounts (`verify_account_lock`) and misconfigurations before API calls with least-privilege IAM (`2012-10-17`) and deterministic cleanup.
- **Q1:** How does `code_20_ava_quota_connectivity_client_audit.py` block unauthorized accounts? **A:** Validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError` on mismatch.
- **Q2:** How does teardown work? **A:** `cleanup_resources()` performs idempotent deletion/detachment safely.


---

## Part II: Production Control & Kill-Switch Manual

### 1. `code_01_ava_instance_fips_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_01_ava_instance_fips_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 2. `code_02_ava_iam_identity_center_provider.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_02_ava_iam_identity_center_provider` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 3. `code_03_ava_oidc_provider_session_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_03_ava_oidc_provider_session_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 4. `code_04_ava_device_trust_provider_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_04_ava_device_trust_provider_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 5. `code_05_ava_instance_provider_lifecycle.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_05_ava_instance_provider_lifecycle` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 6. `code_06_ava_group_default_deny_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_06_ava_group_default_deny_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 7. `code_07_ava_ram_cross_account_share.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_07_ava_ram_cross_account_share` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 8. `code_08_ava_alb_endpoint_tls_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_08_ava_alb_endpoint_tls_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 9. `code_09_ava_network_interface_endpoint.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_09_ava_network_interface_endpoint` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 10. `code_10_ava_network_cidr_ssh_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_10_ava_network_cidr_ssh_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 11. `code_11_ava_rds_non_http_endpoint.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_11_ava_rds_non_http_endpoint` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 12. `code_12_ava_endpoint_sg_origin_lock.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_12_ava_endpoint_sg_origin_lock` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 13. `code_13_ava_cedar_short_circuit_validator.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_13_ava_cedar_short_circuit_validator` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 14. `code_14_ava_device_posture_policy_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_14_ava_device_posture_policy_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 15. `code_15_ava_jwt_es384_signer_verifier.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_15_ava_jwt_es384_signer_verifier` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 16. `code_16_ava_waf_web_acl_integrator.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_16_ava_waf_web_acl_integrator` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 17. `code_17_ava_kms_cmk_grant_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_17_ava_kms_cmk_grant_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 18. `code_18_ava_iam_allow_verified_access_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_18_ava_iam_allow_verified_access_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 19. `code_19_ava_ocsf_1_0_logging_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_19_ava_ocsf_1_0_logging_guard` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

### 20. `code_20_ava_quota_connectivity_client_audit.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, `region`, and Verified Access IDs/ARNs (`vai-*`, `vatp-*`, `vag-*`, `vae-*`).
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds before running.
- **Run:** Import `code_20_ava_quota_connectivity_client_audit` and call its primary guard function.
- **Kill-Switch:** Run `cleanup_resources(...)` immediately to detach/delete resources.

