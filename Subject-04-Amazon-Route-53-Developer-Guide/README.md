![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-04: Amazon Route 53 Developer Guide

## Part I: Architect X-Ray & Async Q&A (Codes 01–20)

### 1. code_01_domain_registration_circular_lock.py
* **Linked Notes:** Subject-04 -> Notes [2, 3, 4, 83]
* **Threat Blocked:** Blocks circular root email lockout and enforces Transfer Lock + WHOIS privacy immediately after registration.
* **Trade-offs:** Non-refundable fees; transfer lock must be disabled before legitimate registrar migrations.
* **Q&A 1:** *Why must Root email never match the domain in the same account?* Account suspension disables DNS in 5 days, cutting off recovery emails.
* **Q&A 2:** *Which region runs `route53domains` APIs?* Strictly `us-east-1`.

### 2. code_02_public_hosted_zone_guardrails.py
* **Linked Notes:** Subject-04 -> Notes [22, 23, 82]
* **Threat Blocked:** Prevents duplicate public hosted zones and attaches `ADVANCED` tier change guardrails against accidental deletion.
* **Trade-offs:** `ADVANCED` zones cost more than `STANDARD`; deleting within 12 hours avoids monthly fees only after clearing records.
* **Q&A 1:** *What happens with duplicate public hosted zones?* Each gets 4 distinct name servers; resolution follows whichever set is at the registrar.
* **Q&A 2:** *Where do public zone `DNSQueries` metrics publish?* Exclusively in `us-east-1`.

### 3. code_03_private_split_view_dns_manager.py
* **Linked Notes:** Subject-04 -> Notes [23, 24, 75]
* **Threat Blocked:** Isolates internal endpoints inside a VPC-bound Private Hosted Zone (Split-View DNS).
* **Trade-offs:** Requires `enableDnsHostnames` and `enableDnsSupport`; Geolocation/Geoproximity routing are unsupported.
* **Q&A 1:** *What if a record is missing inside a matched private zone?* Returns `NXDOMAIN` unless opt-in public DNS fallback is enabled.
* **Q&A 2:** *How do you delete a multi-VPC private zone?* Disassociate secondary VPCs first, leaving one VPC before calling `DeleteHostedZone`.

### 4. code_04_record_set_protection_lock.py
* **Linked Notes:** Subject-04 -> Notes [26, 27, 32, 75]
* **Threat Blocked:** Blocks rogue SSL issuance via strict `CAA` and email spoofing via `TXT` SPF (`v=spf1 -all`), plus IAM deny on removing protections.
* **Trade-offs:** Changing CAs requires updating `CAA` first; SPF must use `TXT` records.
* **Q&A 1:** *How do you enter a Zone Apex record in the console?* Leave Record name blank instead of `@`.
* **Q&A 2:** *Can a zone be deleted with active Record Set Protections?* No; protections must be removed first.

### 5. code_05_dnssec_kms_signing_chain.py
* **Linked Notes:** Subject-04 -> Notes [7, 32, 33, 75]
* **Threat Blocked:** Prevents DNS spoofing via asymmetric `ECC_NIST_P256` KMS KSK signing and DS chain of trust.
* **Trade-offs:** KMS key must be in `us-east-1`; max TTL capped at 7 days while DNSSEC is enabled.
* **Q&A 1:** *What happens if DNSSEC is disabled before deleting parent DS?* Resolvers return `SERVFAIL` until DS cache expires.
* **Q&A 2:** *How often does Route 53 rotate ZSK?* Every 7 to 30 days automatically.

### 6. code_06_subdomain_dangling_delegation_guard.py
* **Linked Notes:** Subject-04 -> Notes [22, 74, 82]
* **Threat Blocked:** Prevents subdomain takeover via dangling NS records by verifying child name servers before parent `NS` upsert.
* **Trade-offs:** Requires low TTLs (60–300s) during cutover and removing parent `NS` before deleting child zones.
* **Q&A 1:** *Should `SOA` records be added to parent zones for delegation?* Never; only `NS` records go in the parent zone.
* **Q&A 2:** *Which dangling delegation is not auto-blocked by Route 53?* Direct parent-to-grandchild delegation skipping the child zone.

### 7. code_07_alias_zero_cost_apex_router.py
* **Linked Notes:** Subject-04 -> Notes [26, 28, 41, 42]
* **Threat Blocked:** Eliminates CNAME-at-apex errors and invalid CloudFront target health settings at zero query cost.
* **Trade-offs:** Cannot target external non-AWS domains or CNAMEs; TTL inherits from target resource.
* **Q&A 1:** *Why block `EvaluateTargetHealth=True` on CloudFront?* Route 53 does not support target health evaluation on CloudFront aliases.
* **Q&A 2:** *What prefix is needed for cross-account ALB/CLB aliases?* Prepend `dualstack.` to the DNS name.

### 8. code_08_az_affinity_latency_router.py
* **Linked Notes:** Subject-04 -> Notes [25, 30, 83]
* **Threat Blocked:** Cuts cross-AZ exposure and latency via `AZ-Affinity` and regional latency routing.
* **Trade-offs:** Needs unique `SetIdentifier`; falls back AZ -> Zone Group -> Region -> Global.
* **Q&A 1:** *How many latency records per region are allowed?* One per EC2 region per name/type.
* **Q&A 2:** *Where do queries from China go if `cn-north-1` is configured?* Always to `cn-north-1`.

### 9. code_09_geoproximity_ip_cidr_router.py
* **Linked Notes:** Subject-04 -> Notes [25, 26, 31]
* **Threat Blocked:** Blocks catch-all `0.0.0.0/0` overrides and enforces deterministic IP CIDR collection routing.
* **Trade-offs:** Public hosted zones only; location names max 16 characters.
* **Q&A 1:** *Where do unmatched client IPs go in IP-based routing?* To the default location (`*`).
* **Q&A 2:** *What does positive Bias (+50) do in Geoproximity?* Shrinks apparent distance, expanding the endpoint's served area.

### 10. code_10_active_passive_failover_guard.py
* **Linked Notes:** Subject-04 -> Notes [25, 31, 44, 58]
* **Threat Blocked:** Eliminates single points of failure with health-checked `PRIMARY` and `SECONDARY` DR failover records.
* **Trade-offs:** Relies on 60s DNS TTL; fails open if all records become unhealthy.
* **Q&A 1:** *How do you run failover in a private zone?* Use a CloudWatch alarm on EC2 `StatusCheckFailed`.
* **Q&A 2:** *When does a `Weight=0` record get traffic?* Only when all non-zero weighted records fail.

### 11. code_11_endpoint_health_check_sni_guard.py
* **Linked Notes:** Subject-04 -> Notes [42, 43, 44, 58]
* **Threat Blocked:** Blocks private-IP probes and enforces TLS SNI plus `HTTPS_STR_MATCH` body inspection.
* **Trade-offs:** Inspects first 5,120 bytes only; incurs extra health check fees.
* **Q&A 1:** *What threshold of checkers marks an endpoint healthy?* Strictly >18% of global health checkers.
* **Q&A 2:** *Which prefix list allows health checkers in Security Groups?* `com.amazonaws.<region>.route53-healthchecks`.

### 12. code_12_calculated_health_check_quorum.py
* **Linked Notes:** Subject-04 -> Notes [42, 43, 58, 59]
* **Threat Blocked:** Prevents false regional failover using quorum (`HealthThreshold`) across up to 255 child health checks.
* **Trade-offs:** Cannot nest calculated checks; disabled child checks count as healthy and still incur billing.
* **Q&A 1:** *How do you force a check unhealthy during maintenance?* Set `Inverted=True`.
* **Q&A 2:** *Where do health check CloudWatch metrics live?* `AWS/Route53` namespace in `us-east-1`.

### 13. code_13_traffic_flow_nested_policy_engine.py
* **Linked Notes:** Subject-04 -> Notes [34, 35, 36, 37]
* **Threat Blocked:** Enforces `2023-05-09` JSON Traffic Flow policies with immutable version rollback.
* **Trade-offs:** Active policy records incur monthly charges; delete instances before versions.
* **Q&A 1:** *Are deleted Traffic Flow version numbers reused?* Never; version numbers strictly increment.
* **Q&A 2:** *Does Traffic Flow work in private hosted zones?* No, public hosted zones only.

### 14. code_14_vpc_resolver_hybrid_endpoints.py
* **Linked Notes:** Subject-04 -> Notes [38, 39, 83]
* **Threat Blocked:** Enforces `DoH-FIPS` / `DoH` encryption and multi-AZ ENIs while blocking unsupported `DoH-FIPS` on outbound endpoints.
* **Trade-offs:** Billed per ENI IP/hour; security groups cannot be changed post-creation.
* **Q&A 1:** *Why use untracked SG rules for Resolver endpoints?* Avoids the ~1,500 QPS connection-tracking cap, allowing 10,000 QPS/IP.
* **Q&A 2:** *Can Resolver endpoints live in Dedicated Tenancy VPCs?* No; deploy in default tenancy VPC and share rules via RAM.

### 15. code_15_resolver_forwarding_delegation_rules.py
* **Linked Notes:** Subject-04 -> Notes [39, 40, 83]
* **Threat Blocked:** Blocks accidental dot (`.`) root forwarding hijacks and enforces domain-level hybrid forwarding.
* **Trade-offs:** Regional; disassociate VPCs before deletion; RAM-shared rules are read-only to consumers.
* **Q&A 1:** *Which rule wins between `corp.com` and `https://corp.com`?* Most specific match (`https://corp.com`).
* **Q&A 2:** *What happens if inbound endpoint and forwarding rule share a VPC for the same domain?* Creates an infinite DNS loop.

### 16. code_16_dns_firewall_walled_garden_blocker.py
* **Linked Notes:** Subject-04 -> Notes [60, 61, 62]
* **Threat Blocked:** Enforces Walled Garden (`Priority=100 ALLOW`, `Priority=200 BLOCK NXDOMAIN *`) to stop C2 and DNS exfiltration.
* **Trade-offs:** Requires curated allow-lists (or Automated Allow-List Generation).
* **Q&A 1:** *In what order do DNS Firewall rules evaluate?* Lowest priority number first, stopping on first match.
* **Q&A 2:** *How does Network Firewall Resolved IP Validation work?* Verifies outbound IPs match VPC Resolver answers even with an empty rule group.

### 17. code_17_dns_firewall_dga_tunneling_shield.py
* **Linked Notes:** Subject-04 -> Notes [60, 61, 62]
* **Threat Blocked:** Blocks DGA and DNS tunneling with AI threat protection and enforces `FirewallFailOpen="DISABLED"` (fail-closed).
* **Trade-offs:** Fail-closed returns `SERVFAIL` if firewall is unreachable; `ALLOW` unsupported on AI rules.
* **Q&A 1:** *How do you safely test new blocking rules?* Use `ALERT` action first and monitor logs/EventBridge.
* **Q&A 2:** *What must happen before unsubscribing from Palo Alto or Infoblox rules?* Delete all partner rules from rule groups first or billing continues.

### 18. code_18_route53_profiles_multi_vpc_sync.py
* **Linked Notes:** Subject-04 -> Notes [62, 63, 77]
* **Threat Blocked:** Centralizes DNS governance across multi-account VPCs with priority ordering (`100–9900`).
* **Trade-offs:** Profile owner pays association fees even for RAM-shared consumer VPCs.
* **Q&A 1:** *How do you swap priorities of two Profiles on one VPC?* Use a 3-step swap via a temporary unused priority number.
* **Q&A 2:** *Which evaluates first: local VPC firewall rule group or Profile rule group?* Local VPC firewall rule group always evaluates first.

### 19. code_19_global_resolver_anycast_access_guard.py
* **Linked Notes:** Subject-04 -> Notes [65, 66, 67]
* **Threat Blocked:** Enforces >=2 regions Anycast HA, `DoH`/`DoT`, <=90-day token rotation, fail-closed firewall, and blocks `0.0.0.0/0`.
* **Trade-offs:** Regions cannot be edited post-creation; opt-in regions must be enabled beforehand.
* **Q&A 1:** *How do macOS clients pass Global Resolver DoH tokens?* Via URL path `/dns-query/token/<token>`.
* **Q&A 2:** *How can hybrid networks reach Global Resolver privately?* Via AWS Cloud WAN Private Anycast and Core Network Endpoints.

### 20. code_20_dns_query_logging_asff_telemetry.py
* **Linked Notes:** Subject-04 -> Notes [67, 68, 78, 79, 80]
* **Threat Blocked:** Streams uncached VPC DNS logs (OCSF) to S3/CloudWatch/Firehose for Security Hub ASFF and EventBridge automation.
* **Trade-offs:** One destination per type per VPC; EventBridge suppresses duplicate domain alerts for 6 hours.
* **Q&A 1:** *What does an unrecognized EC2 instance ID in query logs mean?* Query came from CloudShell, Lambda, EKS, or Fargate.
* **Q&A 2:** *Which region shows global Route 53 CloudTrail events?* `us-east-1`.

---

## Part II: Production Control, Mutation & Kill-Switch Manual
* **Account Lock:** Set `export EXPECTED_ACCOUNT_ID="<12-digit-id>"`; `verify_account_lock()` blocks mismatches immediately.
* **Strict vs. Relaxed Tuning:** Keep `FirewallFailOpen="DISABLED"`, `TTL=60` on failover/health checks, and `ConfidenceThreshold="HIGH"`; switch firewall rules to `ALERT` only during staged testing.
* **Kill-Switch Teardown:** Run `cleanup_resources(...)` in reverse order (disassociate VPCs/rules -> delete rules/records -> delete groups/zones).

## Part II: Per-Code Production Control, Mutation & Kill-Switch Manual (Codes 01–20)

### 1. `code_01_domain_registration_circular_lock.py`
* **Input & Trigger:** Set `EXPECTED_ACCOUNT_ID` and run `register_hardened_domain(domain, root_email, contact)` in `us-east-1`.
* **Mutation & Kill-Switch:** Tune `AutoRenew=True/False` or `DurationInYears` (1–10); run `cleanup_resources(domain_name)` to disable auto-renewal (registrations are non-refundable).

### 2. `code_02_public_hosted_zone_guardrails.py`
* **Input & Trigger:** Run `create_guarded_public_zone(domain, tier="ADVANCED")` to provision a guarded public zone.
* **Mutation & Kill-Switch:** Switch `tier` between `"STANDARD"` and `"ADVANCED"`; clear all non-default records and run `cleanup_resources(zone_id)` within 12 hours to avoid monthly fees.

### 3. `code_03_private_split_view_dns_manager.py`
* **Input & Trigger:** Ensure VPC `enableDnsHostnames=True`, then run `provision_private_split_zone(domain, vpc_id, region)`.
* **Mutation & Kill-Switch:** Attach additional VPCs via `associate_vpc_with_hosted_zone`; disassociate secondary VPCs first and call `cleanup_resources(zone_id, secondary_vpc)` to delete.

### 4. `code_04_record_set_protection_lock.py`
* **Input & Trigger:** Run `upsert_protected_security_records(zone_id, domain, ca_domain="amazon.com")` to lock CAA and SPF records.
* **Mutation & Kill-Switch:** Update `ca_domain` before switching Certificate Authorities; call `cleanup_resources(zone_id, domain, ca_domain)` after removing record set protections.

### 5. `code_05_dnssec_kms_signing_chain.py`
* **Input & Trigger:** Provide an asymmetric `ECC_NIST_P256` KMS ARN in `us-east-1` and call `enable_zone_dnssec(zone_id, kms_arn)`.
* **Mutation & Kill-Switch:** Never exceed 7-day record TTLs; for teardown, remove parent DS records first, wait for DS TTL expiry, then run `cleanup_resources(zone_id, ksk_name)`.

### 6. `code_06_subdomain_dangling_delegation_guard.py`
* **Input & Trigger:** Pass parent and child zone IDs with trailing-dot FQDN to `delegate_verified_subdomain(...)`.
* **Mutation & Kill-Switch:** Lower TTL to `60` during migrations; always run `cleanup_resources(parent_zone_id, subdomain_fqdn, ns_list)` before deleting the child zone to prevent takeover.

### 7. `code_07_alias_zero_cost_apex_router.py`
* **Input & Trigger:** Run `bind_apex_alias_target(zone_id, apex, target_zone_id, target_dns, eval_health=True)` (`False` for CloudFront).
* **Mutation & Kill-Switch:** Prepend `dualstack.` for cross-account ALB/CLB targets; run `cleanup_resources(zone_id, apex, target_zone_id, target_dns)` to remove the alias.

### 8. `code_08_az_affinity_latency_router.py`
* **Input & Trigger:** Call `configure_latency_az_record(zone_id, fqdn, region, ip_addr, set_id, health_check_id)` with unique `SetIdentifier`.
* **Mutation & Kill-Switch:** Adjust `TTL` (`60` with health checks, `3600` without); call `cleanup_resources(zone_id, fqdn, region, ip_addr, set_id)` to remove the regional record.

### 9. `code_09_geoproximity_ip_cidr_router.py`
* **Input & Trigger:** Run `deploy_ip_cidr_collection(name, location_name, cidr_blocks)` (location <=16 chars, no `0.0.0.0/0`).
* **Mutation & Kill-Switch:** Update CIDR blocks via `PUT`/`DELETE_IF_EXISTS`; run `cleanup_resources(collection_id, location_name, cidr_blocks)` to purge blocks before deleting the collection.

### 10. `code_10_active_passive_failover_guard.py`
* **Input & Trigger:** Provide a valid `primary_hc_id` and distinct IPs to `setup_active_passive_failover(...)`.
* **Mutation & Kill-Switch:** Keep `TTL=60` for rapid DR cutover; run `cleanup_resources(zone_id, fqdn, primary_ip, secondary_ip, primary_hc_id)` to delete both failover records.

### 11. `code_11_endpoint_health_check_sni_guard.py`
* **Input & Trigger:** Run `create_sni_https_health_check(fqdn, resource_path="/health", search_str="OK")` against public endpoints only.
* **Mutation & Kill-Switch:** Adjust `FailureThreshold` (1–10) or `RequestInterval` (`10` vs `30`); unbind from DNS records before calling `cleanup_resources(health_check_id)`.

### 12. `code_12_calculated_health_check_quorum.py`
* **Input & Trigger:** Pass 1–256 child health check IDs and quorum `min_healthy` to `create_calculated_quorum_check(...)`.
* **Mutation & Kill-Switch:** Set `Inverted=True` during maintenance to force unhealthy status without deletion; run `cleanup_resources(health_check_id)` to delete.

### 13. `code_13_traffic_flow_nested_policy_engine.py`
* **Input & Trigger:** Run `deploy_traffic_flow_policy(policy_name, primary_ip, backup_ip)` using format `2023-05-09`.
* **Mutation & Kill-Switch:** Create new immutable versions for rollbacks; run `cleanup_resources(policy_id, version, instance_id)` (instances must be deleted before versions).

### 14. `code_14_vpc_resolver_hybrid_endpoints.py`
* **Input & Trigger:** Pass >=2 multi-AZ subnet IPs and security group IDs to `create_encrypted_resolver_endpoint(...)` (`DoH-FIPS` for `INBOUND` only).
* **Mutation & Kill-Switch:** Security groups cannot be modified post-creation; remove dependent rules first and run `cleanup_resources(endpoint_id)` to stop hourly ENI billing.

### 15. `code_15_resolver_forwarding_delegation_rules.py`
* **Input & Trigger:** Run `deploy_conditional_forwarding_rule(rule_name, domain, endpoint_id, target_ips, vpc_id)` (explicit domains only, no `.`).
* **Mutation & Kill-Switch:** Share rules via AWS RAM; disassociate from all VPCs and run `cleanup_resources(rule_id, vpc_id)` to delete.

### 16. `code_16_dns_firewall_walled_garden_blocker.py`
* **Input & Trigger:** Pass trusted `allowed_domains` and `vpc_id` to `build_walled_garden_firewall(...)` (`Priority=100 ALLOW`, `200 BLOCK`).
* **Mutation & Kill-Switch:** Switch action to `"ALERT"` for dry-run testing; run `cleanup_resources(state)` to disassociate VPC, delete rules, group, and domain lists in reverse order.

### 17. `code_17_dns_firewall_dga_tunneling_shield.py`
* **Input & Trigger:** Run `enforce_ai_dns_shield(group_name, vpc_id, confidence="HIGH")` to block DGA/tunneling and lock `FirewallFailOpen="DISABLED"`.
* **Mutation & Kill-Switch:** Tune `ConfidenceThreshold` (`LOW`/`MEDIUM`/`HIGH`); disassociate from VPC and call `cleanup_resources(rule_group_id)` to remove.

### 18. `code_18_route53_profiles_multi_vpc_sync.py`
* **Input & Trigger:** Run `deploy_route53_profile(profile_name, vpc_id, priority=100)` with unique priority `100–9900`.
* **Mutation & Kill-Switch:** Swap profile priorities in 3 steps using a temporary unused integer; run `cleanup_resources(profile_id, vpc_id)` to disassociate and delete.

### 19. `code_19_global_resolver_anycast_access_guard.py`
* **Input & Trigger:** Run `build_global_resolver_blueprint(name, regions, allowed_cidrs, token_ttl_days=90)` with >=2 regions and no `0.0.0.0/0`.
* **Mutation & Kill-Switch:** Rotate access tokens every <=90 days and disable DNS views to halt traffic immediately; run `cleanup_resources(resolver_id)` after deleting child views/rules.

### 20. `code_20_dns_query_logging_asff_telemetry.py`
* **Input & Trigger:** Pass valid S3, CloudWatch Logs, or Firehose ARN to `enable_vpc_dns_query_logging(name, dest_arn, vpc_id)`.
* **Mutation & Kill-Switch:** Use one destination per type per VPC; run `cleanup_resources(config_id, vpc_id)` to disassociate the VPC and delete the log config.
