# Incident Response Report — Compromise of Host 10.0.0.50

| | |
|---|---|
| **Incident ID** | NTL-2026-001 |
| **Classification** | Simulated incident (detection lab exercise; all traffic is synthetic) |
| **Severity** | High: confirmed host compromise with data exfiltration |
| **Status** | Analysis complete; recommendations pending |
| **Incident date** | January 15, 2026 |
| **Report date** | November 29, 2026 |
| **Analyst** | Sahadat Amzad |
| **Evidence** | `lab.pcap` (12,147 packets); Splunk index `netlab` (`netlab:conn`, 1,960 flows; `netlab:dns`, 780 queries) |

---

## 1. Executive summary

On January 15, 2026, an external attacker at `203.0.113.37` compromised internal workstation `10.0.0.50` and used it to steal data. The attack took 40 minutes from first contact to bulk exfiltration.

The attacker scanned five internal hosts, found SSH exposed on `10.0.0.50`, and guessed a valid password after 160 attempts. About 18 minutes later the host began checking in with the attacker's command-and-control (C2) server every 60 seconds. It then exfiltrated data through two channels: covertly through 180 DNS queries to an attacker-controlled domain, and directly through a 1.4 MB upload to an external server.

Five independent Splunk detections fired on this activity, and all five implicate `10.0.0.50`. Every detection was verified against the raw packet capture. The root cause was an internet-reachable SSH service that accepted password authentication without rate limiting.

**Immediate actions:** isolate `10.0.0.50`, block the three attacker indicators, and reset the credentials of the compromised account.

---

## 2. Scope and method

**Data sources**
- **Packet capture (`lab.pcap`):** primary evidence; full packet contents for the period 09:00–10:55 EST.
- **SIEM logs (Splunk, index `netlab`):** connection and DNS metadata extracted from the capture by `pcap_to_logs.py`, used for detection and correlation.

**Method**
1. Ran five SPL detections, one per attack technique (see `detections/`).
2. Correlated the results on the SOC dashboard (`dashboards/soc_dashboard.xml`).
3. Verified each alert at the packet level in Wireshark, recording frame numbers and exact timestamps.

**Times** in this report are Eastern Standard Time (EST), with UTC in parentheses. EST = UTC − 5.

---

## 3. Indicators of compromise

| Indicator | Type | Role |
|---|---|---|
| `203.0.113.37` | IPv4 (external) | Scanner, brute-force source, and C2 server |
| `198.51.100.23` | IPv4 (external) | Exfiltration drop site |
| `exfil-c2.com` | Domain | Attacker-controlled domain used for DNS tunneling |
| `data.exfil-c2.com` | Subdomain | Parent of all tunneling queries |
| TCP 443, ~60 s interval, ~110-byte payloads | Network behavior | C2 beacon pattern from the compromised host |
| TCP 30318 (source port) | Network artifact | Fixed source port used by the scanning tool |

**Affected asset:** `10.0.0.50` (internal workstation; SSH service exposed on TCP 22).
**Also scanned, no compromise observed:** `10.0.0.10`, `10.0.0.20`, `10.0.0.51`, `10.0.0.52`.

---

## 4. Timeline

| Time EST (UTC) | Event | Evidence |
|---|---|---|
| 09:30:00.000 (14:30:00) | Port scan begins against `10.0.0.50` | Frame 4673 |
| **09:30:00.011 (14:30:00)** | **`10.0.0.50` answers SYN-ACK on TCP 22: SSH is open** | Frame 4676 |
| 09:30:02 – 09:30:11 | Scan continues against `.51`, `.52`, `.10`, `.20` (≈2.2 s each); all ports closed | Conversations view |
| 09:40:00.000 (14:40:00) | SSH brute force begins against `10.0.0.50` | Frame 8167 |
| **09:41:48.072 (14:41:48)** | **160th attempt succeeds**; server returns a 1,238-byte response instead of 20–60 bytes | Frame 9342 |
| 09:41:48 – 10:00:00 | **No network activity from the attacker** (see §8, visibility gap) | — |
| 10:00:00 (15:00:00) | C2 beaconing begins: `10.0.0.50` → `203.0.113.37:443` every ~60 s | Frame 9401 |
| 10:01:40.000 (15:01:40) | DNS tunneling begins: queries for `*.data.exfil-c2.com` via internal resolver `10.0.0.1` | Frame 9415 |
| 10:03:15.319 (15:03:15) | DNS tunneling ends (180 queries in 95 s) | Frame 9787 |
| 10:10:00.000 (15:10:00) | Bulk exfiltration begins: `10.0.0.50` → `198.51.100.23:443` | Frame 9831 |
| 10:10:24.8 (15:10:24) | Exfiltration ends: 1.4 MB transferred | Conversations view |
| ~10:54:12 (15:54:12) | Last observed C2 beacon (55 total) | Conversations view |

**Elapsed:** 11 min 48 s from first scan to valid credentials; 40 min from first scan to bulk exfiltration.

---

## 5. Findings

### 5.1 Reconnaissance: external port scan
**Detection:** `203.0.113.37` contacted **209 distinct destination ports**. No benign host exceeded 2. (`detections/01_port_scan.spl`)

**Packet evidence:**
- 1,090 TCP SYN probes (5 hosts × 218 probes) sent 10 ms apart, all from the same source port, 30318. Reusing one source port across every probe is characteristic of a scanning tool; normal clients use a new port per connection.
- 1,089 probes were refused with RST. One was accepted: `10.0.0.50` replied **SYN-ACK from port 22** (frame 4676). This is the moment the attacker learned SSH was reachable.
- Hosts were scanned sequentially, ≈2.2 s each, in the order `.50`, `.51`, `.52`, `.10`, `.20`.
- Port 22 appears twice in the scanner's probe list, so the SYN-ACK was sent twice; Wireshark labels the second one (frame 4754) as a retransmission.

![Port scan probes](../screenshots/wireshark/ws_02a_portscan_syns.jpg)
![SSH found open](../screenshots/wireshark/ws_02b_ssh_port_found_open.jpg)

### 5.2 Initial access: SSH password guessing
**Detection:** 160 SSH connections from `203.0.113.37` to `10.0.0.50` in under two minutes. (`detections/02_ssh_bruteforce.spl`)

**Packet evidence:**
- 160 complete TCP sessions to port 22 between 09:40:00 and 09:41:48, one every 0.3–1.1 s, each from a new source port. Unlike the scan, every session completed the handshake and exchanged data: these were real login attempts.
- For the first 159 sessions the server's reply was 20–60 bytes, consistent with an authentication failure. In the 160th session (frame 9342) the server sent **1,238 bytes**, consistent with an authenticated session being established.
- The brute force stops immediately after that session, which is further indication the attacker had what they needed.

![Brute force attempts](../screenshots/wireshark/ws_03a_ssh_bruteforce.jpg)
![Successful login](../screenshots/wireshark/ws_03b_ssh_successful_login.jpg)

### 5.3 Command and control: beaconing
**Detection:** 54 intervals between connections from `10.0.0.50` to `203.0.113.37`, averaging **60.2 s** with a standard deviation of **0.86 s**, a coefficient of variation of **0.014**. (`detections/03_c2_beacon.spl`)

**Packet evidence:**
- 55 TCP connections to `203.0.113.37:443` from 10:00 to ~10:54. With Wireshark's time column set to "seconds since previous displayed packet," every interval falls between **59.1 s and 61.4 s**.
- Each connection carries a small request (~80–140 bytes) and a small response (~100–200 bytes), consistent with a check-in and tasking exchange rather than user activity.
- The destination is the same address that scanned and brute-forced the host. The host was attacked by `203.0.113.37` and then began initiating connections back to it, which ties the C2 channel directly to the intrusion.
- The beacon uses TCP 443 so that it resembles ordinary HTTPS traffic and passes outbound firewall rules.

![Beacon intervals](../screenshots/wireshark/ws_04_c2_beacon_intervals.jpg)

### 5.4 Exfiltration: DNS tunneling
**Detection:** 180 queries from `10.0.0.50` under `exfil-c2.com`, all 180 unique, with an average longest label of **39.8 characters** against 6–10 for every legitimate domain. (`detections/04_dns_tunnel.spl`)

**Packet evidence:**
- 180 DNS A-record queries between 10:01:40 and 10:03:15, each for a different name of the form `<30–50 random characters>.data.exfil-c2.com`.
- The queries were sent to the **organization's own resolver, `10.0.0.1`**, which forwards them to the authoritative server for `exfil-c2.com`, the attacker. The compromised host never contacted the attacker directly on this channel, so a firewall allowing internal DNS would not block it.
- The labels carry roughly 7 KB of encoded text in total. The channel is low-bandwidth but rarely filtered.

![DNS tunneling](../screenshots/wireshark/ws_05_dns_tunneling.jpg)

### 5.5 Exfiltration: bulk transfer to drop site
**Detection:** `10.0.0.50` sent **1,400,000 bytes** to `198.51.100.23`. The largest benign outbound total is under 3,000 bytes. (`detections/05_data_exfil.spl`)

**Packet evidence:**
- A single TCP session to `198.51.100.23:443` beginning at 10:10:00, lasting 24.8 s.
- 1,001 outbound segments carrying 1,400 bytes each; the return direction carries only acknowledgments (54 kB of headers). The traffic is almost entirely one-way, outbound.
- This was the largest conversation in the entire capture by volume, and it went to an address no other host contacted.

![Bulk exfiltration](../screenshots/wireshark/ws_06_data_exfiltration.jpg)

---

## 6. Correlation

| Detection | Attacker side | `10.0.0.50` role |
|---|---|---|
| Port scan | `203.0.113.37` | Target |
| SSH brute force | `203.0.113.37` | Target |
| C2 beacon | `203.0.113.37` | Source |
| DNS tunneling | `exfil-c2.com` | Source |
| Data exfiltration | `198.51.100.23` | Source |

Each detection examines a different behavior: port variety, connection count, timing regularity, DNS label length, and outbound volume. None of them depends on another. Their agreement on a single host, in a coherent order, establishes that `10.0.0.50` was compromised. The role reversal after 09:41:48, from target of inbound connections to originator of outbound ones, marks the point of compromise.

![SOC dashboard](../screenshots/dashboard_1_overview.png)

---

## 7. MITRE ATT&CK mapping

| Tactic | Technique | Observed behavior |
|---|---|---|
| Reconnaissance (TA0043) | **T1595** Active Scanning | 1,090 SYN probes across 5 hosts from an external address |
| Credential Access (TA0006) | **T1110.001** Brute Force: Password Guessing | 160 SSH login attempts in 108 s |
| Initial Access (TA0001) | **T1133** External Remote Services | SSH reachable from the internet |
| Initial Access (TA0001) | **T1078** Valid Accounts | Attacker authenticated with a guessed credential |
| Command and Control (TA0011) | **T1071.001** Application Layer Protocol: Web Protocols | 60 s check-ins to `203.0.113.37` on TCP 443 |
| Command and Control (TA0011) | **T1071.004** Application Layer Protocol: DNS | Communication encoded in DNS query names |
| Exfiltration (TA0010) | **T1048.003** Exfiltration Over Unencrypted Non-C2 Protocol | Data carried in DNS queries to `exfil-c2.com` |
| Exfiltration (TA0010) | **T1048.002** Exfiltration Over Asymmetric Encrypted Non-C2 Protocol | 1.4 MB over TCP 443 to a drop site separate from the C2 server |

**Not observed:** Execution, Persistence, and Privilege Escalation. These almost certainly occurred during the 18-minute gap (§8) but are not visible in network data.

---

## 8. Gaps and limitations

**Visibility gap, 09:41:48 to 10:00:00.** The attacker held an authenticated SSH session, but SSH is encrypted and no further attacker traffic appears for 18 minutes. The malware that began beaconing at 10:00 was most likely installed in this window. Confirming how it was installed, what persists on the host, and what data was staged requires host-based evidence (shell history, authentication logs, EDR telemetry, a disk image), none of which was collected.

**Contents of the stolen data are unknown.** The bulk transfer was over TCP 443 and the DNS payload is encoded. The volume is established (≈1.4 MB plus ≈7 KB); the contents are not.

**SIEM timestamp offset.** Packet-level verification revealed that Splunk displays every event **5 hours later** than it occurred (for example, the scan appears at 2:30 PM rather than 9:30 AM EST). `pcap_to_logs.py` writes UTC timestamps without a timezone marker, and Splunk interpreted them as local Eastern time. Event *ordering* and *intervals* are unaffected, so every detection result is valid, but absolute times taken from the dashboard are wrong. This report uses packet timestamps throughout. Fix: append `Z` to the timestamps in the pipeline, or set `TZ = UTC` on both sourcetypes.

**Synthetic data.** The traffic was generated for this exercise. Payloads are zero-filled, and Wireshark's labels of some segments as "TCP Keep-Alive" or "SSL Continuation Data" are artifacts of how the packets were constructed, not attacker behavior.

---

## 9. Recommendations

### Immediate: containment and eradication
1. **Isolate `10.0.0.50`** from the network while preserving it for host forensics (memory capture, then disk image).
2. **Block** `203.0.113.37` and `198.51.100.23` at the perimeter, and sinkhole `exfil-c2.com` on the internal resolver.
3. **Reset the compromised account's password** and review any other account that shares it. Search authentication logs on all hosts for logins from `203.0.113.37`.
4. **Hunt for other infected hosts:** run the beacon and DNS-tunnel detections across the full environment, and check whether any other host has contacted the three indicators.
5. **Rebuild `10.0.0.50`** from a known-good image rather than cleaning it.

### Short term: close the entry point
| Control | Effect | ATT&CK mitigation |
|---|---|---|
| Disable SSH password authentication; require keys | Removes anything to guess | M1042 |
| Remove SSH from internet exposure; require VPN or bastion | Attacker cannot reach port 22 at all | M1035 |
| Require MFA for remote access | A guessed password alone is not sufficient | M1032 |
| Rate limiting / fail2ban / temporary lockout | Makes guessing impractically slow | M1036 |

### Longer term: detection and egress
1. **Egress filtering.** Deny outbound connections from workstations to arbitrary internet hosts except through a proxy. This would have blocked the bulk exfiltration and likely the beacon (M1037).
2. **DNS controls.** Alert on long or high-entropy query labels in real time, and apply a response-policy zone for known-bad domains.
3. **Detection improvements.**
   - Extend the port-scan detection to count unique host:port targets, so it also catches horizontal sweeps of a few ports across many hosts.
   - Add payload-size consistency to the beacon detection, so it holds up against beacons with randomized timing.
   - Correct the SIEM timezone configuration (§8).
   - Deploy the detections as scheduled alerts with notification, rather than search-time queries.
4. **Host telemetry.** Deploy EDR or at minimum centralized authentication and process logging, so a gap like 09:41–10:00 can be explained next time.

---

## Appendix A: Detection summary

| # | Detection | Logic | Result |
|---|---|---|---|
| 1 | Port scan | `dc(dest_port) by src > 50` | `203.0.113.37`, 209 ports |
| 2 | SSH brute force | `count by src, dest` where `dest_port=22`, `> 20` | `203.0.113.37 → 10.0.0.50`, 160 |
| 3 | C2 beacon | `streamstats` inter-arrival gap; CV `< 0.1`, mean `> 5 s`, `≥ 20` samples | `10.0.0.50 → 203.0.113.37`, CV 0.014 |
| 4 | DNS tunneling | per parent domain: `> 20` queries, avg label `> 20` chars | `10.0.0.50 → exfil-c2.com`, 180 queries |
| 5 | Data exfiltration | `sum(bytes_out) by src, dest > 1,000,000` | `10.0.0.50 → 198.51.100.23`, 1.4 MB |

Full SPL: `detections/`. Dashboard: `dashboards/soc_dashboard.xml`.

## Appendix B: Wireshark filters used

| Purpose | Display filter |
|---|---|
| Scan probes | `ip.src==203.0.113.37 && tcp.flags.syn==1 && tcp.flags.ack==0 && frame.time_relative < 2000` |
| Open-port reply | `ip.src==10.0.0.50 && ip.dst==203.0.113.37 && tcp.flags.syn==1 && tcp.flags.ack==1 && frame.time_relative < 2000` |
| Brute-force attempts | `ip.src==203.0.113.37 && ip.dst==10.0.0.50 && tcp.dstport==22 && tcp.flags.syn==1 && tcp.flags.ack==0 && frame.time_relative > 2000` |
| SSH server responses | `ip.src==10.0.0.50 && tcp.srcport==22 && tcp.len > 0` |
| Beacon connections | `ip.src==10.0.0.50 && ip.dst==203.0.113.37 && tcp.dstport==443 && tcp.flags.syn==1 && tcp.flags.ack==0` |
| DNS tunneling | `dns.flags.response==0 && dns.qry.name contains "exfil-c2"` |
| Bulk exfiltration | `ip.addr==198.51.100.23` |
