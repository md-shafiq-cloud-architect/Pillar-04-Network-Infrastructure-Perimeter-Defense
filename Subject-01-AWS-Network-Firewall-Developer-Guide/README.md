![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: AWS Network Firewall Developer Guide (Enterprise Perimeter Defense)

> **Architect & Owner:** MD SHAFIQUL ISLAM SHRABAN (md-shafiq-cloud-architect)
> **Cloud & Pillar:** AWS | Pillar-04-Network-Infrastructure-Perimeter-Defense
> **Linked Notes:** Serial Numbers `[1 - 31]` (Including **November 2026 Official AWS Updates**)

## Part I: Architect X-Ray (`code_01` – `code_20`)

### `code_01_anfw_routed_firewall_and_subnet_guard.py` — Linked Notes [1, 2, 3, 4]
Enforces dedicated FirewallDedicated subnets (1 per AZ, 100 Gbps/AZ), DeleteProtection, and READY health posture. Trade-off: requires separate firewall subnets outside workload CIDRs.
* **Async Q&A 1:** *Why must firewall endpoints reside in dedicated subnets?* Endpoints cannot inspect traffic originating from instances inside the same subnet.
* **Async Q&A 2:** *What happens if DeleteProtection is disabled?* The posture audit raises POSTURE_BLOCK immediately.

### `code_02_anfw_symmetric_routing_and_igw_edge_guard.py` — Linked Notes [1, 2, 3, 26, 27, 30]
Audits workload egress and IGW Edge ingress route tables to ensure symmetric Same-AZ routing through the exact firewall VPC endpoint. Trade-off: requires maintaining per-AZ route tables.
* **Async Q&A 1:** *Why does asymmetric routing break stateful inspection?* Return packets hitting a different AZ endpoint lack state table entries and get dropped.
* **Async Q&A 2:** *Where does ingress traffic route first in an IGW Edge setup?* From the Internet Gateway Edge route table directly to the firewall VPCE.

### `code_03_anfw_next_gen_policy_v2_and_embedded_rules.py` — Linked Notes [1, 2, 3, 4, 8, 21, 28, 29]
Enforces drop-by-default (aws:drop/reject) on Next Generation policies, validates MONITOR/ENFORCE modes, and caps embedded rules at 30,000. Trade-off: embedded rules cannot use domain lists or cross-account sharing.
* **Async Q&A 1:** *What ARN resource type do Next Generation policies use?* firewall-policy-v2 managed via V2 APIs.
* **Async Q&A 2:** *How should new Next Generation policies be validated safely?* Deploy in MONITOR mode first and inspect engine: fw/td alert logs before switching to ENFORCE.

### `code_04_anfw_firewall_vs_ips_engine_and_bypass_guard.py` — Linked Notes [1, 8, 9, 10, 11, 28]
Validates Firewall engine rule priorities (1-65535), anchors TLS rules to tls:client_hello, enforces flow scope on IPS bypass (accept:flow,pass:flow), and blocks Priority fields on IPS rules. Trade-off: requires carrier TCP rules.
* **Async Q&A 1:** *How does IPS engine evaluation differ from Firewall engine?* Firewall rules use explicit Priority (1-65535), while IPS evaluates pass -> drop -> reject -> alert.
* **Async Q&A 2:** *What scope is mandatory when bypassing the IPS engine?* flow scope using accept:flow,pass:flow chaining.

### `code_05_anfw_classic_policy_and_stream_exception_guard.py` — Linked Notes [1, 3, 8, 9, 12, 13]
Hardens Classic Network Firewall policies with STRICT_ORDER stateful evaluation, blocks insecure CONTINUE stream exception policies, and bounds TCP idle timeout within [60..6000]s. Trade-off: strict ordering requires careful layer ordering.
* **Async Q&A 1:** *Why block StreamExceptionPolicy CONTINUE in production?* It permits uninspected mid-stream packets to pass through when state is missing.
* **Async Q&A 2:** *What is the default TCP idle timeout in Classic policies?* 350 seconds (configurable from 60 to 6000 seconds).

### `code_06_anfw_stateless_rule_analyzer_and_capacity_guard.py` — Linked Notes [1, 3, 14]
Computes multiplicative stateless WCU capacity (<= 30,000) and executes DryRun AnalyzeRuleGroup checks to catch asymmetric forwarding and TCP flag mismatches pre-deployment. Trade-off: high-cardinality port/CIDR combinations consume capacity rapidly.
* **Async Q&A 1:** *How is stateless rule group capacity calculated?* Multiplicatively across protocols, sources, destinations, and port ranges (max 30,000).
* **Async Q&A 2:** *How do you detect asymmetric stateless rules before deployment?* Run create_rule_group with DryRun=True and AnalyzeRuleGroup=True.

### `code_07_anfw_suricata_8_strict_order_and_domain_list.py` — Linked Notes [11, 12, 13, 14]
Blocks unsupported Suricata keywords (dataset, iprep, lua, file.data), enforces Suricata 8.0.3 websocket protocol syntax over legacy http rules, and requires custom HOME_NET CIDRs. Trade-off: centralized architectures must keep HOME_NET synced with spoke CIDRs.
* **Async Q&A 1:** *What changed for WebSocket rules in Suricata 8.0.3?* WebSocket traffic uses the dedicated 'websocket' protocol keyword instead of 'http'.
* **Async Q&A 2:** *Why customize HOME_NET in centralized inspection?* Default HOME_NET covers only the inspection VPC CIDR, missing spoke VPC traffic.

### `code_08_anfw_active_threat_defense_and_managed_rules.py` — Linked Notes [2, 15, 16]
Builds version-matched AWS Managed Rule Group ARNs (ips-rulegroup vs. stateful-rulegroup) including MadPot Active Threat Defense and applies DROP_TO_ALERT overrides to prevent false positives. Trade-off: alert mode logs threats without blocking until tuned.
* **Async Q&A 1:** *Which ARN prefix does Active Threat Defense use in Next Gen policies?* arn:aws:network-firewall:<region>:aws-managed:ips-rulegroup/...
* **Async Q&A 2:** *How do you safely test managed threat signatures in production?* Apply StatefulRuleGroupOverride with Action=DROP_TO_ALERT first.

### `code_09_anfw_geoip_url_category_and_endpoint_vpc_filter.py` — Linked Notes [4, 10, 12, 13]
Enforces active TLS Inspection when using aws_url_category, prevents combining category filters with geoip in one rule, and blocks aws_firewall_endpoint_vpc on TGW firewalls. Trade-off: full URL path filtering requires TLS decryption.
* **Async Q&A 1:** *Why does aws_url_category require TLS Inspection?* Full URL paths are encrypted inside HTTPS payloads unless decrypted by TLS Inspection.
* **Async Q&A 2:** *How do you distinguish overlapping CIDRs across spoke VPCs?* Use the aws_firewall_endpoint_vpc:[vpc-id] rule option.

### `code_10_anfw_context_aware_rules_and_context_sets.py` — Linked Notes [16, 17, 27, 29]
Validates TGW-attached firewall prerequisites, TCP-only destination context matching, NetworkFirewallContextStoreReadOnly IAM role presence, and the 5 Security Groups per ENI limit. Trade-off: unsupported on VPC-attached firewalls or UDP/ICMP destination rules.
* **Async Q&A 1:** *Which firewalls support Context-Aware rules?* Transit Gateway-attached firewalls onboarded to AWS Network Manager Context Store.
* **Async Q&A 2:** *What is the maximum Security Groups per ENI limit for context matching?* 5 Security Groups per ENI.

### `code_11_anfw_tls_inspection_and_domain_fronting_shield.py` — Linked Notes [4, 17, 18, 19, 27, 28]
Blocks TLS Inspection alongside cross-account VPCEs, enforces the 10-server-cert quota, requires DROP/REJECT on revoked certificates, and enforces paired TLS SNI + HTTP Host rules against Domain Fronting. Trade-off: adds decryption latency and requires private CA trust.
* **Async Q&A 1:** *How do you prevent Domain Fronting under TLS Inspection?* Author matching rules for both TLS SNI (tls:client_hello) and decrypted HTTP Host headers.
* **Async Q&A 2:** *Can TLS Inspection run with cross-account VPC endpoint associations?* No, AWS blocks combining cross-account VPCE associations with TLS Inspection.

### `code_12_anfw_resolved_ip_validation_dns_firewall.py` — Linked Notes [19, 23, 25, 29]
Validates Route 53 Resolver DNS Firewall rule group IDs (rslvr-frg-*), enforces Same-AZ or TGW routing, and requires a 24-hour ALERT soak period before enabling DROP/REJECT. Trade-off: cross-AZ traffic without TGW can trigger false unresolved IP drops.
* **Async Q&A 1:** *Why soak Resolved IP validation in ALERT mode for 24 hours?* Allows existing client DNS caches to expire and repopulate via Route 53 Resolver.
* **Async Q&A 2:** *What attack does Resolved IP validation block?* Spoofed SNI or HTTP Host headers connecting to unauthorized destination IPs.

### `code_13_anfw_ecs_eks_container_associations_guard.py` — Linked Notes [11, 19, 20, 29]
Prevents mixing static IP sets with Container Associations, enforces the 30-association quota, requires awsvpc mode on ECS, and verifies SNAT is disabled on EKS VPC CNI. Trade-off: requires AWSServiceRoleForNetworkFirewall EventBridge tracking.
* **Async Q&A 1:** *Why must SNAT be disabled on EKS VPC CNI for Container Associations?* Preserves real pod source IPs so firewall rules can match container traffic accurately.
* **Async Q&A 2:** *How many Container Associations can one rule group hold?* Up to 30 Container Associations (and zero static IP sets).

### `code_14_anfw_nat_proxy_firewall_explicit_proxy_guard.py` — Linked Notes [3, 4, 5, 6, 27, 29]
Enforces standard listener ports 3128 (HTTP) and 8443 (HTTPS), bounds NAT IP allocation to [1..8] IPs per gateway, and mandates blocking DNS/mDNS spoofing to 169.254.169.253. Trade-off: workloads must configure HTTP_PROXY/HTTPS_PROXY variables.
* **Async Q&A 1:** *What default ports does NAT/Proxy Firewall listen on?* Port 3128 for HTTP and port 8443 for HTTPS explicit proxy traffic.
* **Async Q&A 2:** *How do you prevent domain spoofing through the explicit proxy?* Block DNS/mDNS traffic to 169.254.169.253 and add it to the Resolved IP bypass list.

### `code_15_anfw_automated_internet_firewall_nsm_guard.py` — Linked Notes [1, 6, 22]
Validates Network Security Manager (NSM) inline IGW connectivity modes (bidirectional, outbound-only, flexible) and verifies AWSServiceRoleForNetworkFirewallIGW presence. Trade-off: abstracts route tables into NSM deployment policies.
* **Async Q&A 1:** *What are the three subnet connectivity modes in Automated Internet Firewall?* bidirectional, outbound-only, and flexible.
* **Async Q&A 2:** *Which service-linked role manages NAT Elastic IPs for Automated Internet Firewall?* AWSServiceRoleForNetworkFirewallIGW.

### `code_16_anfw_tgw_attached_firewall_and_ram_sharing.py` — Linked Notes [4, 5, 20, 30, 31]
Enforces TGW ApplianceMode, blocks cross-account RAM sharing when TLS Inspection is active, and verifies exact Availability Zone ID (use1-az1) alignment across accounts. Trade-off: TGW-attached firewalls use static TGW routes only.
* **Async Q&A 1:** *Why must cross-account consumers align Availability Zone IDs (e.g., use1-az1)?* Logical AZ names (us-east-1a) map to different physical zones across AWS accounts.
* **Async Q&A 2:** *Can a firewall with TLS Inspection be shared via AWS RAM?* No, TLS Inspection configurations are strictly single-account.

### `code_17_anfw_multi_vpce_associations_and_deployment_models.py` — Linked Notes [3, 4, 5, 30, 31]
Enforces the 50 secondary VPC endpoint limit per primary firewall/AZ, validates Same-AZ ID deployment, and blocks unsupported IPv6 EIGW ingress routing on secondary endpoints. Trade-off: secondary endpoints reduce cost via 1:1 NAT Gateway fee waivers.
* **Async Q&A 1:** *How many secondary VPC endpoint associations are supported per primary firewall/AZ?* Up to 50 secondary VPC endpoint associations.
* **Async Q&A 2:** *What cost benefit do secondary VPCEs provide alongside NAT Gateways?* 1:1 hourly and data processing cost waiver for paired NAT Gateways.

### `code_18_anfw_state_table_flow_capture_and_flush_ops.py` — Linked Notes [5, 29]
Restricts Flow Flush operations to the primary firewall owner, enforces the 1 concurrent operation per AZ throttle limit, and validates [1..20] 5-tuple flow filters. Trade-off: Flow Flush operations are irreversible once started.
* **Async Q&A 1:** *When should you run a Flow Flush operation?* After updating rules when you need existing active connections re-evaluated immediately.
* **Async Q&A 2:** *How many concurrent flow operations can run per Availability Zone?* Maximum 1 concurrent operation per AZ.

### `code_19_anfw_eve_json_logging_s3_cw_firehose_guard.py` — Linked Notes [2, 8, 17, 23, 24, 25, 26]
Validates FLOW, ALERT, and TLS EVE JSON log configurations and enforces aws:SourceAccount bucket policy conditions on S3 log destinations. Trade-off: S3 delivery takes 8-12 minutes vs. 3-6 minutes for CloudWatch Logs.
* **Async Q&A 1:** *What are the three stateful log types in AWS Network Firewall?* FLOW (netflow), ALERT (alert), and TLS (tls) in Suricata EVE JSON format.
* **Async Q&A 2:** *How long does log delivery take to CloudWatch vs. Amazon S3?* 3-6 minutes to CloudWatch Logs/Firehose and 8-12 minutes to Amazon S3.

### `code_20_anfw_kms_fail_closed_privatelink_and_quotas.py` — Linked Notes [4, 5, 20, 21, 22, 28, 29]
Verifies KMS key Enabled state and aws:network-firewall:resource-id grant context to prevent FAIL_CLOSED traffic blackouts, audits 5-firewall/20-policy quotas, and tracks Smithy RPC v2 CBOR readiness. Trade-off: revoking a KMS grant requires recreating the firewall.
* **Async Q&A 1:** *What happens if a Customer Managed KMS key or grant is revoked?* The firewall transitions to FAIL_CLOSED and drops all network traffic immediately.
* **Async Q&A 2:** *What benefit does the Nov 2026 Smithy RPC v2 CBOR protocol provide?* Up to 15% lower latency and smaller payload sizes compared to AWS JSON.

---

## Part II: Production Control, Mutation & Kill-Switch Manual (`code_01` – `code_20`)

* **`code_01_anfw_routed_firewall_and_subnet_guard.py`:** Set EXPECTED_ACCOUNT_ID and run validate_dedicated_firewall_subnets() and audit_firewall_posture(); call cleanup_resources(firewall_name).
* **`code_02_anfw_symmetric_routing_and_igw_edge_guard.py`:** Set EXPECTED_ACCOUNT_ID and call audit_symmetric_az_routing(); call cleanup_resources(route_table_id, dest_cidr).
* **`code_03_anfw_next_gen_policy_v2_and_embedded_rules.py`:** Set EXPECTED_ACCOUNT_ID and run deploy_next_gen_policy_v2(); call cleanup_resources(policy_name).
* **`code_04_anfw_firewall_vs_ips_engine_and_bypass_guard.py`:** Set EXPECTED_ACCOUNT_ID and call validate_next_gen_rule_grammar(); call cleanup_resources(rule_group_name, group_type).
* **`code_05_anfw_classic_policy_and_stream_exception_guard.py`:** Set EXPECTED_ACCOUNT_ID and call validate_classic_policy_hardening(); call cleanup_resources(policy_name).
* **`code_06_anfw_stateless_rule_analyzer_and_capacity_guard.py`:** Set EXPECTED_ACCOUNT_ID and call analyze_and_deploy_stateless_rg(); call cleanup_resources(rg_name).
* **`code_07_anfw_suricata_8_strict_order_and_domain_list.py`:** Set EXPECTED_ACCOUNT_ID and call validate_suricata_8_rules(); call cleanup_resources(rg_name).
* **`code_08_anfw_active_threat_defense_and_managed_rules.py`:** Set EXPECTED_ACCOUNT_ID and call build_managed_rule_group_reference(); call cleanup_resources(sns_topic_arn).
* **`code_09_anfw_geoip_url_category_and_endpoint_vpc_filter.py`:** Set EXPECTED_ACCOUNT_ID and call validate_advanced_suricata_filters(); call cleanup_resources().
* **`code_10_anfw_context_aware_rules_and_context_sets.py`:** Set EXPECTED_ACCOUNT_ID and call validate_context_aware_setup(); call cleanup_resources().
* **`code_11_anfw_tls_inspection_and_domain_fronting_shield.py`:** Set EXPECTED_ACCOUNT_ID and call validate_tls_inspection_and_fronting_defense(); call cleanup_resources(tls_config_name).
* **`code_12_anfw_resolved_ip_validation_dns_firewall.py`:** Set EXPECTED_ACCOUNT_ID and call validate_resolved_ip_config(); call cleanup_resources().
* **`code_13_anfw_ecs_eks_container_associations_guard.py`:** Set EXPECTED_ACCOUNT_ID and call validate_container_association_spec(); call cleanup_resources(assoc_arn).
* **`code_14_anfw_nat_proxy_firewall_explicit_proxy_guard.py`:** Set EXPECTED_ACCOUNT_ID and call validate_nat_proxy_configuration(); call cleanup_resources(allocation_ids).
* **`code_15_anfw_automated_internet_firewall_nsm_guard.py`:** Set EXPECTED_ACCOUNT_ID and call validate_automated_internet_firewall(); call cleanup_resources().
* **`code_16_anfw_tgw_attached_firewall_and_ram_sharing.py`:** Set EXPECTED_ACCOUNT_ID and call validate_tgw_firewall_and_ram_alignment(); call cleanup_resources(tgw_attachment_id).
* **`code_17_anfw_multi_vpce_associations_and_deployment_models.py`:** Set EXPECTED_ACCOUNT_ID and call validate_secondary_vpce_association(); call cleanup_resources(vpce_assoc_arn).
* **`code_18_anfw_state_table_flow_capture_and_flush_ops.py`:** Set EXPECTED_ACCOUNT_ID and call execute_guarded_flow_flush(); call cleanup_resources().
* **`code_19_anfw_eve_json_logging_s3_cw_firehose_guard.py`:** Set EXPECTED_ACCOUNT_ID and call validate_logging_destinations_and_s3_policy(); call cleanup_resources(firewall_name).
* **`code_20_anfw_kms_fail_closed_privatelink_and_quotas.py`:** Set EXPECTED_ACCOUNT_ID and call audit_kms_and_quotas(); call cleanup_resources().
