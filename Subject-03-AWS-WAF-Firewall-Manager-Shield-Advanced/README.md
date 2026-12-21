![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-03-AWS-WAF-Firewall-Manager-Shield-Advanced

## Part I: Architect X-Ray & Async Q&A (All 20 Hardened Guards)

### 1. `code_01_waf_web_acl_wcu_guard.py` (Subject-03 -> Notes [1, 2, 8, 21, 41])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS WAFv2 Web ACL Creation with WCU Budget & Scope Enforcement*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_01_waf_web_acl_wcu_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 2. `code_02_waf_rule_priority_action_guard.py` (Subject-03 -> Notes [1, 3, 22, 36])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS WAFv2 Rule Priority Ordering & Count-Before-Allow Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_02_waf_rule_priority_action_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 3. `code_03_waf_body_inspection_oversize_guard.py` (Subject-03 -> Notes [4, 7, 21, 41])
**Architect X-Ray:** Enforces zero-trust guardrails for *Body Inspection Size Limit (8KB ALB vs 64KB CloudFront) & Oversize Block Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_03_waf_body_inspection_oversize_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 4. `code_04_waf_json_pointer_transform_guard.py` (Subject-03 -> Notes [5, 6])
**Architect X-Ray:** Enforces zero-trust guardrails for *JSON Body Pointer Inspection & Pre-Parse HPP Text Transformation Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_04_waf_json_pointer_transform_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 5. `code_05_waf_forwarded_ip_asn_geo_guard.py` (Subject-03 -> Notes [5, 6, 21])
**Architect X-Ray:** Enforces zero-trust guardrails for *Forwarded Client IP (X-Forwarded-For), IPSet & ASN/Geo Match Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_05_waf_forwarded_ip_asn_geo_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 6. `code_06_waf_sqli_xss_high_sensitivity.py` (Subject-03 -> Notes [4, 6, 7])
**Architect X-Ray:** Enforces zero-trust guardrails for *High-Sensitivity SQLi (30 WCU) & AllQueryArguments XSS (50 WCU) Rule Builder*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_06_waf_sqli_xss_high_sensitivity.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 7. `code_07_waf_rate_based_aggregation_guard.py` (Subject-03 -> Notes [7, 8, 23])
**Architect X-Ray:** Enforces zero-trust guardrails for *Rate-Based Rule Guard (60s-600s Window, Aggregation Keys & Non-Allow Lock)*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_07_waf_rate_based_aggregation_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 8. `code_08_waf_managed_rules_crs_version_guard.py` (Subject-03 -> Notes [8, 9, 10, 11, 17])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Managed Rules CRS (700 WCU) & Version Expiration Audit Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_08_waf_managed_rules_crs_version_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 9. `code_09_waf_acfp_atp_fraud_control.py` (Subject-03 -> Notes [3, 12, 13, 24, 25, 26])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS WAF Fraud Control ACFP (Signup) & ATP (Login) Enforcement Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_09_waf_acfp_atp_fraud_control.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 10. `code_10_waf_bot_control_ai_monetize.py` (Subject-03 -> Notes [2, 4, 14, 15, 26, 27, 28, 32])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS WAF Bot Control (COMMON/TARGETED) & AI Traffic Monetize (HTTP 402) Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_10_waf_bot_control_ai_monetize.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 11. `code_11_waf_token_domain_immunity_guard.py` (Subject-03 -> Notes [2, 23, 24, 31])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS WAF Token Immunity Time (60s-259200s), Domain List & Missing Token Blocker*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_11_waf_token_domain_immunity_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 12. `code_12_waf_custom_response_synthetic_label.py` (Subject-03 -> Notes [21, 22])
**Architect X-Ray:** Enforces zero-trust guardrails for *Custom Block Responses & Synthetic Label Interpolation Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_12_waf_custom_response_synthetic_label.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 13. `code_13_waf_logging_pii_redaction_guard.py` (Subject-03 -> Notes [32, 33, 34, 35, 36])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS WAFv2 Traffic Logging (aws-waf-logs-*) & PII Data Protection Redaction Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_13_waf_logging_pii_redaction_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 14. `code_14_shield_advanced_protection_health.py` (Subject-03 -> Notes [50, 51, 54, 56, 57])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Shield Advanced Resource Protection & Route 53 Health-Based Detection Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_14_shield_advanced_protection_health.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 15. `code_15_shield_srt_proactive_flow_logs.py` (Subject-03 -> Notes [54, 58, 59, 60])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Shield Response Team (SRT) DRT Role & Proactive Engagement Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_15_shield_srt_proactive_flow_logs.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 16. `code_16_shield_network_security_director.py` (Subject-03 -> Notes [1, 60, 61, 62])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Shield Network Security Director Topology & Public Exposure Finding Audit*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_16_shield_network_security_director.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 17. `code_17_fms_org_admin_config_guard.py` (Subject-03 -> Notes [62, 63, 71, 73])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Firewall Manager Delegated Admin & Continuous AWS Config Prerequisite Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_17_fms_org_admin_config_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 18. `code_18_fms_waf_retrofit_policy_guard.py` (Subject-03 -> Notes [63, 64, 65, 67, 68])
**Architect X-Ray:** Enforces zero-trust guardrails for *AWS Firewall Manager WAFv2 Policy, PREFM/POSTFM Ordering & Retrofit Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_18_fms_waf_retrofit_policy_guard.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 19. `code_19_fms_sg_nacl_network_firewall.py` (Subject-03 -> Notes [64, 65, 67, 69, 70])
**Architect X-Ray:** Enforces zero-trust guardrails for *Firewall Manager VPC Security Group, NACL (FMManaged) & /28 Network Firewall Guard*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_19_fms_sg_nacl_network_firewall.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.

### 20. `code_20_fms_confused_deputy_iam_audit.py` (Subject-03 -> Notes [38, 39, 68, 72, 73, 75])
**Architect X-Ray:** Enforces zero-trust guardrails for *Cross-Service Confused Deputy Prevention (aws:SourceArn/SourceAccount) & FMS IAM Audit*, blocking unauthorized accounts (`verify_account_lock`) and misconfigurations prior to AWS API execution using least-privilege IAM (`2012-10-17`) and deterministic reverse-order teardown.
- **Q1:** How does `code_20_fms_confused_deputy_iam_audit.py` block unauthorized cross-account execution? **A:** It validates `sts.get_caller_identity()` against `EXPECTED_ACCOUNT_ID` before any call and raises `PermissionError` on mismatch.
- **Q2:** How does emergency rollback work? **A:** Calling `cleanup_resources()` performs idempotent deletion/detachment safely.


---

## Part II: Production Control & Kill-Switch Manual

### 1. `code_01_waf_web_acl_wcu_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_01_waf_web_acl_wcu_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 2. `code_02_waf_rule_priority_action_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_02_waf_rule_priority_action_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 3. `code_03_waf_body_inspection_oversize_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_03_waf_body_inspection_oversize_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 4. `code_04_waf_json_pointer_transform_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_04_waf_json_pointer_transform_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 5. `code_05_waf_forwarded_ip_asn_geo_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_05_waf_forwarded_ip_asn_geo_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 6. `code_06_waf_sqli_xss_high_sensitivity.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_06_waf_sqli_xss_high_sensitivity` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 7. `code_07_waf_rate_based_aggregation_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_07_waf_rate_based_aggregation_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 8. `code_08_waf_managed_rules_crs_version_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_08_waf_managed_rules_crs_version_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 9. `code_09_waf_acfp_atp_fraud_control.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_09_waf_acfp_atp_fraud_control` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 10. `code_10_waf_bot_control_ai_monetize.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_10_waf_bot_control_ai_monetize` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 11. `code_11_waf_token_domain_immunity_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_11_waf_token_domain_immunity_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 12. `code_12_waf_custom_response_synthetic_label.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_12_waf_custom_response_synthetic_label` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 13. `code_13_waf_logging_pii_redaction_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_13_waf_logging_pii_redaction_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 14. `code_14_shield_advanced_protection_health.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_14_shield_advanced_protection_health` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 15. `code_15_shield_srt_proactive_flow_logs.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_15_shield_srt_proactive_flow_logs` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 16. `code_16_shield_network_security_director.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_16_shield_network_security_director` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 17. `code_17_fms_org_admin_config_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_17_fms_org_admin_config_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 18. `code_18_fms_waf_retrofit_policy_guard.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_18_fms_waf_retrofit_policy_guard` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 19. `code_19_fms_sg_nacl_network_firewall.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_19_fms_sg_nacl_network_firewall` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

### 20. `code_20_fms_confused_deputy_iam_audit.py` — Control & Kill-Switch
- **Input:** Set `EXPECTED_ACCOUNT_ID`, target AWS `region`, and required WAFv2/Shield/FMS ARNs or rule configurations.
- **Tuning:** Adjust `LEAST_PRIVILEGE_POLICY` or guard thresholds (WCU budget, body limit, rate window, CIDR/subnet bounds) before execution.
- **Run:** Import `code_20_fms_confused_deputy_iam_audit` and call its primary guard function with an authenticated `boto3` client.
- **Kill-Switch:** Execute `cleanup_resources(...)` immediately to delete/disassociate resources or clear active guard state.

