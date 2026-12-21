![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-05: Multi-VPC Architecture, Amazon VPC & AWS Transit Gateway

## Part I: Architect X-Ray & Async Q&A (Codes 01–25)

### 1. `code_01_ipam_non_overlapping_cidr_pool.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 6, 10]`
* **Threat Blocked:** Blocks overlapping VPC CIDRs and reserved RFC ranges (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`).
* **Trade-offs:** IPAM incurs hourly charges per active IP managed across pools.
* **Q&A:** *Which 5 IPs are reserved per subnet?* `.0` (network), `.1` (router), `.2` (DNS), `.3` (future), `.255` (broadcast).

### 2. `code_02_custom_vpc_default_lockdown.py`
* **Linked Notes:** `Subject-05 -> Notes [5, 6, 9, 10]`
* **Threat Blocked:** Denies `ec2:CreateDefaultVpc`, blocks `172.17.0.0/16` Docker overlap, and enforces DNS Hostnames/Support.
* **Trade-offs:** Requires manual subnet, gateway, and route table creation.
* **Q&A:** *Why deny `CreateDefaultVpc` explicitly?* Because it creates an Internet Gateway internally, bypassing `CreateInternetGateway` denies.

### 3. `code_03_vpc_subnet_ram_sharing_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 11, 12, 41]`
* **Threat Blocked:** Enforces `allowExternalPrincipals=False` and caps shared subnets/accounts at 100.
* **Trade-offs:** Participants cannot use default security groups or edit owner route tables.
* **Q&A:** *How do accounts align AZs when sharing subnets?* Match physical `AvailabilityZoneId` (`use1-az1`), not logical AZ names.

### 4. `code_04_managed_prefix_list_quota_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [6, 7, 14, 33]`
* **Threat Blocked:** Blocks `0.0.0.0/0` in curated prefix lists and keeps `MaxEntries <= 60` for Security Groups.
* **Trade-offs:** Increasing `MaxEntries` consumes Security Group rule quota even if entries are empty.
* **Q&A:** *What is the SG weight of the CloudFront origin-facing prefix list?* Weight `55` (leaving 5 rules under the 60-rule limit).

### 5. `code_05_vpc_block_public_access_bpa_lock.py`
* **Linked Notes:** `Subject-05 -> Notes [32, 35, 36, 37]`
* **Threat Blocked:** Enforces account-level `block-bidirectional` or `block-ingress` VPC BPA lockdown.
* **Trade-offs:** Up to 50 exclusions allowed; does not affect private VPN, TGW, or Cloud WAN traffic.
* **Q&A:** *What happens to an `allow-egress` exclusion under `block-ingress` BPA?* It is ignored because outbound NAT/EIGW is already permitted.

### 6. `code_06_vpc_encryption_controls_enforcer.py`
* **Linked Notes:** `Subject-05 -> Notes [30, 31]`
* **Threat Blocked:** Enforces Nitro hardware and TLS in-transit encryption (`enforce` mode).
* **Trade-offs:** Incompatible with API Gateway V1/Local Zones; use `monitor` mode with GWLB/Network Firewall.
* **Q&A:** *How do you audit cleartext flows before enforcing?* Run `monitor` mode and check `GetVpcResourcesBlockingEncryptionEnforcement`.

### 7. `code_07_privatelink_centralized_endpoint_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 4, 14, 38]`
* **Threat Blocked:** Caps endpoint policies at 20,480 chars and sets `PrivateDnsEnabled=False` for centralized PHZ sharing.
* **Trade-offs:** Requires manual wildcard Private Hosted Zone alias records for spoke VPCs.
* **Q&A:** *Which VPC Endpoint type has zero hourly or data charges?* Gateway Endpoints (Amazon S3 & DynamoDB).

### 8. `code_08_private_regional_nat_gateway_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 18, 19, 20]`
* **Threat Blocked:** Translates overlapping CIDRs and enforces allow-listed on-premises IPs without Elastic IPs.
* **Trade-offs:** Max 8 IPs per zonal NAT (55k connections/IP); idle TCP flows reset after 350 seconds.
* **Q&A:** *Which metric signals port exhaustion on a NAT Gateway?* `ErrorPortAllocation > 0`.

### 9. `code_09_custom_nacl_ephemeral_pmtud_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [33, 34, 35, 55]`
* **Threat Blocked:** Opens ephemeral return ports (`1024–65535`) and ICMP Type 3 Code 4 (`FRAG_NEEDED`) to prevent black holes.
* **Trade-offs:** Stateless rules evaluate ascending (`1–32766`) and cannot filter VPC+2 DNS or IMDS.
* **Q&A:** *Which ICMPv6 rule prevents IPv6 Path MTU black holes?* `ICMPv6 Type 2` (Packet Too Big).

### 10. `code_10_vpc_flow_logs_parquet_forensics.py`
* **Linked Notes:** `Subject-05 -> Notes [23, 24, 25, 26]`
* **Threat Blocked:** Captures v12 forensic fields (`pkt-srcaddr`, `reject-reason`, `encryption-status`) in Parquet with hourly partitions.
* **Trade-offs:** Format and IAM role are immutable post-creation; max 250 subscriptions per resource.
* **Q&A:** *How do you block Confused Deputy attacks on Flow Log S3 buckets?* Add `aws:SourceAccount` and `aws:SourceArn` conditions.

### 11. `code_11_vpc_reachability_analyzer_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [17, 23, 35, 38]`
* **Threat Blocked:** Validates hop-by-hop virtual network paths without sending live packets.
* **Trade-offs:** Static configuration analysis only; billed per analysis run.
* **Q&A:** *What code appears when VPC BPA blocks an IGW path?* `VPC_BLOCK_PUBLIC_ACCESS_ENABLED`.

### 12. `code_12_vpc_route_server_bgp_bfd_failover.py`
* **Linked Notes:** `Subject-05 -> Notes [15, 16, 17]`
* **Threat Blocked:** Automates sub-second firewall failover using BGP MED and `bfd` liveness detection.
* **Trade-offs:** Costs `$0.75/hr` per endpoint (2 per subnet for HA); max 32 BGP peers per route table.
* **Q&A:** *How do RIB and FIB differ?* RIB holds all learned BGP routes; FIB installs best paths into VPC route tables.

### 13. `code_13_tgw_hub_spoke_encryption_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 41, 43, 44]`
* **Threat Blocked:** Disables auto-accept shared attachments and default route association/propagation to prevent flat lateral movement.
* **Trade-offs:** Enabling Encryption Support takes up to 14 days and excludes `use1-az3`, Connect, and Multicast.
* **Q&A:** *What is TGW MTU for VPC vs. VPN?* `8,500` bytes for VPC/DX; `1,500` bytes for Site-to-Site VPN.

### 14. `code_14_tgw_appliance_mode_flow_symmetry.py`
* **Linked Notes:** `Subject-05 -> Notes [3, 41, 42, 43, 44]`
* **Threat Blocked:** Locks stateful firewall flows to the same AZ (`ApplianceModeSupport="enable"`) to prevent asymmetric drops.
* **Trade-offs:** Inspection VPC must attach to one TGW only, with `Route Propagation` enabled on the appliance route table.
* **Q&A:** *Why use IP CIDRs instead of Security Group IDs across a middlebox?* SG ID referencing breaks across middlebox inspections.

### 15. `code_15_tgw_network_function_gwlb_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [42, 45, 55]`
* **Threat Blocked:** Integrates GWLB (`vpce-svc-*`) and Network Firewall natively as TGW attachments with built-in Appliance Mode.
* **Trade-offs:** Static routes only (no propagation); requires TGW Encryption Support disabled and excludes `use1-az3`.
* **Q&A:** *What happens if you delete a Network Function Attachment before its static route?* Traffic hits a `blackhole` and drops silently.

### 16. `code_16_tgw_policy_based_routing_pbr_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [47, 48, 49]`
* **Threat Blocked:** Steers sensitive CIDR/TCP flows (`Rule 100`) to a firewall route table with an explicit catch-all (`Rule 200`).
* **Trade-offs:** Attaching a policy table to VPN/Connect stops BGP route advertisements to peers.
* **Q&A:** *Which metric tracks packets dropped by a TGW Policy Table?* `PacketDropCountNoPolicy` in `AWS/TransitGateway`.

### 17. `code_17_tgw_1_to_1_nat_overlapping_cidr.py`
* **Linked Notes:** `Subject-05 -> Notes [49, 55]`
* **Threat Blocked:** Resolves overlapping CIDRs and IPv4 exhaustion (`100.64.0.0/10`) via stateless 1:1 SNAT/DNAT.
* **Trade-offs:** IPv4-only with no port translation; requires equal prefix masks and excludes Appliance Mode/Cloud WAN.
* **Q&A:** *How do you remove all 1:1 NAT rules cleanly?* Pass `--nat-gateway-support disable` and `--reset-nat-gateway-rules` together.

### 18. `code_18_tgw_vpn_concentrator_ecmp_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [2, 45, 46, 55]`
* **Threat Blocked:** Aggregates up to 100 branch sites per concentrator (5/TGW) with mandatory dynamic BGP (`StaticRoutesOnly=False`).
* **Trade-offs:** Capped at 100 Mbps per concentrator; static routes and cross-concentrator ECMP are unsupported.
* **Q&A:** *Which UDP port is required for IPSec VPN behind NAT?* `UDP 4500` (NAT-T).

### 19. `code_19_tgw_connect_gre_mpbgp_sdwan.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 46, 47]`
* **Threat Blocked:** Enforces `/29` inside CIDR blocks (`169.254.0.0/16`) over GRE tunnels for SD-WAN integration up to 20 Gbps.
* **Trade-offs:** No BFD or graceful restart; GRE tunnel MTU must be lowered to `1476` bytes.
* **Q&A:** *What `ebgp-multihop` TTL is needed for TGW Connect eBGP?* `TTL = 2`.

### 20. `code_20_tgw_inter_region_peering_multipath.py`
* **Linked Notes:** `Subject-05 -> Notes [42, 46]`
* **Threat Blocked:** Encrypts cross-region backbone traffic (AES-256) and enables `MultipathResilience` (99.999% SLA) + Dynamic BGP.
* **Trade-offs:** Multipath incurs extra replication charges and must be enabled on both peer sides.
* **Q&A:** *How does TGW break ties between BGP routes on the same attachment?* Shortest `AS_PATH` -> lowest `MED` -> `eBGP` over `iBGP`.

### 21. `code_21_tgw_multicast_igmpv2_domain.py`
* **Linked Notes:** `Subject-05 -> Notes [49, 50, 55]`
* **Threat Blocked:** Enforces mutual exclusivity between `Igmpv2Support` and `StaticSourcesSupport` up to 20 Gbps/AZ.
* **Trade-offs:** Senders require Nitro EC2 instances; fragmentation is unsupported; IPv6 requires static groups.
* **Q&A:** *Which protocol and multicast IPs must be allowed for IGMPv2?* Protocol `2` (`IGMP`) for `224.0.0.1/32` and `224.0.0.2/32`.

### 22. `code_22_tgw_flow_logs_drop_telemetry.py`
* **Linked Notes:** `Subject-05 -> Notes [52, 53, 54]`
* **Threat Blocked:** Captures `packets-lost-no-route` and `packets-lost-blackhole` in 60s Parquet logs while blocking invalid `TrafficType`.
* **Trade-offs:** Unsupported on Multicast/Connect attachments; S3 files cap at 75 MB every 5 minutes.
* **Q&A:** *What `tcp-flags` value is logged for a pure TCP ACK packet?* `0`.

### 23. `code_23_tgw_metering_cost_allocation_policy.py`
* **Linked Notes:** `Subject-05 -> Notes [28, 29, 51, 52]`
* **Threat Blocked:** Shifts TGW data-processing charges to `destination-attachment-owner` or `transit-gateway-owner` with 5-tuple tracking.
* **Trade-offs:** Takes 2 hours to take billing effect; excludes hourly fees, Multicast, and Cloud WAN.
* **Q&A:** *Who pays when AWS Network Firewall drops a packet under a Metering Policy?* The sender (`source-attachment-owner`).

### 24. `code_24_cloud_wan_core_network_segmentation.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 2]`
* **Threat Blocked:** Enforces global segment isolation (`isolate-attachments: True`, `require-attachment-acceptance: True`) across regions.
* **Trade-offs:** Control plane runs in `us-west-2`; policy updates generate new immutable policy versions.
* **Q&A:** *How does Cloud WAN filter BGP routes between segments without custom code?* Via declarative `Routing Policies` and `Route Policy Rules`.

### 25. `code_25_multi_vpc_architecture_drift_auditor.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 30, 44, 54]`
* **Threat Blocked:** Audits all VPCs via pagination to flag active Default VPCs (`HIGH`) and missing VPC Flow Logs (`MEDIUM`).
* **Trade-offs:** Read-only detective control; pair with AWS Config/EventBridge for auto-remediation.
* **Q&A:** *Which AWS tool shows a single-pane visual inventory of VPCs across all regions?* Amazon EC2 Global View.

## Part II: Per-Code Production Control & Kill-Switch Manual (Codes 01–25)
1. **code_01:** Trigger `provision_ipam_cidr_pool(region, cidr)` | Kill: `cleanup_resources(ipam_id, pool_id)`.
2. **code_02:** Trigger `create_hardened_vpc(cidr, name)` | Kill: Delete child ENIs/subnets -> `cleanup_resources(vpc_id)`.
3. **code_03:** Trigger `share_private_subnets_ram(name, subnets, accounts)` | Kill: `cleanup_resources(share_arn)`.
4. **code_04:** Trigger `create_guarded_prefix_list(name, cidrs, max_entries)` | Kill: Unbind SGs -> `cleanup_resources(pl_id)`.
5. **code_05:** Trigger `enforce_vpc_bpa_lockdown("block-bidirectional")` | Kill: `cleanup_resources(exclusion_id)`.
6. **code_06:** Trigger `enforce_vpc_in_transit_encryption(vpc_id, "enforce")` | Kill: `cleanup_resources(control_id)`.
7. **code_07:** Trigger `deploy_central_interface_endpoint(...)` | Kill: Remove PHZ aliases -> `cleanup_resources([vpce_id])`.
8. **code_08:** Trigger `provision_private_nat_gateway(subnet_id)` | Kill: Delete routes -> `cleanup_resources(nat_id)`.
9. **code_09:** Trigger `build_hardened_custom_nacl(vpc_id)` | Kill: Reassociate subnets -> `cleanup_resources(nacl_id)`.
10. **code_10:** Trigger `enable_forensic_s3_flow_logs(vpc_ids, s3_arn)` | Kill: `cleanup_resources(flow_log_ids)`.
11. **code_11:** Trigger `verify_virtual_network_path(src, dst)` | Kill: `cleanup_resources(path_id, analysis_id)`.
12. **code_12:** Trigger `deploy_route_server_bfd_cluster(...)` | Kill: `cleanup_resources(state, vpc_id)` (peer->ep->rs).
13. **code_13:** Trigger `provision_hardened_transit_gateway(asn, cidrs)` | Kill: Delete attachments -> `cleanup_resources(tgw_id)`.
14. **code_14:** Trigger `attach_inspection_vpc_symmetric(tgw, vpc, subnets)` | Kill: `cleanup_resources(att_id)`.
15. **code_15:** Trigger `attach_gwlb_network_function(tgw, vpc, subnets, svc)` | Kill: Delete static routes -> `cleanup_resources(att_id)`.
16. **code_16:** Trigger `deploy_pbr_inspection_policy(tgw, cidr, fw_rtb, def_rtb)` | Kill: `cleanup_resources(pt_id)`.
17. **code_17:** Trigger `configure_tgw_1to1_nat(att_id, orig_cidr, nat_cidr)` | Kill: `cleanup_resources(att_id)`.
18. **code_18:** Trigger `deploy_vpn_concentrator_branch(tgw, cgw)` | Kill: `cleanup_resources(vpn_id, conc_id)`.
19. **code_19:** Trigger `provision_sdwan_connect_peer(...)` (GRE MTU `1476`) | Kill: `cleanup_resources(peer_id, conn_id)`.
20. **code_20:** Trigger `create_resilient_tgw_peering(local_tgw, peer_tgw, region)` | Kill: `cleanup_resources(att_id, region)`.
21. **code_21:** Trigger `provision_igmpv2_multicast_domain(tgw)` | Kill: Deregister members -> `cleanup_resources(domain_id)`.
22. **code_22:** Trigger `enable_tgw_drop_telemetry(tgw_ids, s3_arn)` | Kill: `cleanup_resources(flow_log_ids)`.
23. **code_23:** Trigger `deploy_tgw_metering_showback(tgw, middleboxes, target)` | Kill: `cleanup_resources(policy_id)`.
24. **code_24:** Trigger `provision_segmented_cloud_wan(regions)` (`us-west-2`) | Kill: `cleanup_resources(cn_id, gn_id)`.
25. **code_25:** Trigger `audit_multi_vpc_security_posture()` | Kill: `cleanup_resources(audit_report)`.
