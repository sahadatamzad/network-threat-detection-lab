# Network Threat Detection & Hunting Lab

A blue-team detection engineering lab built end to end. It generates realistic network traffic containing five embedded attacks, converts the packet capture into SIEM-ready logs, ingests them into Splunk, and detects every attack with SPL. The five detections are then correlated back to a single compromised host.

**Stack:** Python · Scapy · Wireshark · Splunk · SPL · MITRE ATT&CK

![SOC dashboard overview](screenshots/dashboard_1_overview.png)

---

## Results at a glance

Each detection reduces thousands of events to a single row identifying the attacker.

| # | Detection | MITRE ATT&CK | Result |
|---|-----------|--------------|--------|
| 1 | Port scan | T1595 | `203.0.113.37` probed **209 ports** across 5 hosts |
| 2 | SSH brute force | T1110.001 | `203.0.113.37` → `10.0.0.50`, **160 attempts** |
| 3 | C2 beaconing | T1071.001 | `10.0.0.50` → `203.0.113.37` every **60.2 s**, coefficient of variation **0.014** |
| 4 | DNS tunneling | T1048.003 / T1071.004 | `10.0.0.50` → `exfil-c2.com`, **180 unique queries**, avg label length **39.8** |
| 5 | Data exfiltration | T1048.002 | `10.0.0.50` → `198.51.100.23`, **1.4 MB** outbound |

**Correlation:** `10.0.0.50` is the target of detections 1–2 and the source of detections 3–5. Together they form one kill chain on one host:
reconnaissance → initial access → command and control → exfiltration. Every detection was then verified at the packet level in Wireshark and written up in an [incident response report](reports/incident_report.md).

---

## How it works

```
generate_traffic.py  →  lab.pcap  →  pcap_to_logs.py  →  conn.csv + dns.csv  →  Splunk  →  SPL detections
   (Scapy)            (12,147 pkts)    (flow builder)     (1,960 flows /           (index=netlab)
                                                            780 DNS queries)
```

**1. Traffic generation (`generate_traffic.py`).** Scapy builds every packet, including full TCP handshakes and DNS query/response pairs, each with an explicit timestamp. A benign baseline of web browsing and DNS lookups from ~30 workstations provides the noise the attacks hide in. That baseline is what shows the detections are selective rather than matching everything.

**2. Log extraction (`pcap_to_logs.py`).** Production SOCs don't send raw packets to a SIEM. A sensor such as Zeek emits flow metadata. This script plays that role: it folds 12,147 packets into 1,960 bidirectional connection records (`conn.csv`, modeled on Zeek's `conn.log`) and 780 DNS query records (`dns.csv`).

**3. SIEM ingestion.** Both logs are loaded into a dedicated `netlab` index under two sourcetypes, `netlab:conn` and `netlab:dns`. The timestamp is parsed from each record rather than taken from ingestion time, which the beacon analytic depends on.

**4. Detection.** One SPL search per attack, shown below.

---

## The scenario

| Host | Role |
|------|------|
| `10.0.0.10` – `10.0.0.40` | Ordinary workstations (benign baseline) |
| `10.0.0.1` | Gateway / internal DNS resolver |
| **`10.0.0.50`** | **Compromised host** |
| `203.0.113.37` | External attacker and C2 server |
| `198.51.100.23` | Exfiltration drop site |
| `data.exfil-c2.com` | Attacker-controlled domain for DNS tunneling |

All external addresses come from the RFC 5737 documentation ranges, so nothing in the lab points to a real host.

---

## Detections

### 1. Port scan
One source contacting an unusually high number of distinct destination ports. Benign hosts touch at most 2.

```spl
index=netlab sourcetype=netlab:conn
| stats dc(dest_port) as distinct_ports, values(dest) as targets by src
| where distinct_ports > 50
| sort - distinct_ports
```
![Port scan detection](screenshots/01_port_scan.png)

### 2. SSH brute force
Repeated SSH connections from one source to one destination. Grouping by both `src` and `dest` matters: grouping by source alone also counts the port scan's single port-22 probe against each scanned host, inflating the count and listing hosts that were never brute-forced.

```spl
index=netlab sourcetype=netlab:conn dest_port=22
| stats count as attempts by src, dest
| where attempts > 20
| sort - attempts
```
![SSH brute force detection](screenshots/02_ssh_bruteforce.png)

### 3. C2 beaconing
Malware checks in on a near-fixed schedule, so **regularity** is the signal rather than volume. `streamstats` gets the time since the previous connection for each source/destination pair. The search then measures how consistent those gaps are using the coefficient of variation (standard deviation ÷ mean). Because it is scale-independent, one threshold works whether a beacon fires every 5 seconds or every 5 minutes. The `avg_interval > 5` filter excludes activity that is frequent but irregular, such as the port scan and brute force.

```spl
index=netlab sourcetype=netlab:conn
| sort 0 src dest _time
| streamstats current=f last(_time) as prev_time by src dest
| eval gap = _time - prev_time
| where isnotnull(gap)
| stats count as beacons, avg(gap) as avg_interval, stdev(gap) as jitter by src dest
| eval cv = round(jitter / avg_interval, 3)
| eval avg_interval = round(avg_interval, 1), jitter = round(jitter, 2)
| where beacons >= 20 AND avg_interval > 5 AND cv < 0.1
| sort cv
```
![C2 beacon detection](screenshots/03_c2_beacon.png)

*55 connections produce 54 intervals, which is why the result shows 54.*

### 4. DNS tunneling
Data smuggled out inside DNS query names. There are two signals: long subdomain labels (benign labels average 6–9 characters, tunneled ones ~40), and every query being unique, since each one carries a different chunk of data.

```spl
index=netlab sourcetype=netlab:dns
| rex field=query "(?<parent_domain>[^.]+\.[^.]+)$"
| stats count as queries, avg(longest_label) as avg_label_len, max(longest_label) as max_label_len, dc(query) as unique_subdomains by src, parent_domain
| eval avg_label_len = round(avg_label_len, 1)
| where queries > 20 AND avg_label_len > 20
| sort - queries
```
![DNS tunneling detection](screenshots/04_dns_tunnel.png)

### 5. Data exfiltration
A large outbound transfer to a single external host. The largest benign source→destination total in the dataset is under 3,000 bytes.

```spl
index=netlab sourcetype=netlab:conn
| stats sum(bytes_out) as total_out by src, dest
| where total_out > 1000000
| sort - total_out
| eval MB_out = round(total_out / 1024 / 1024, 2)
```
![Data exfiltration detection](screenshots/05_data_exfil.png)

---

## SOC dashboard

All five detections are combined into a single Splunk dashboard ([`dashboards/soc_dashboard.xml`](dashboards/soc_dashboard.xml)). A base search runs every detection once and normalizes the results into one table, which feeds the KPI tiles and the correlation panel. The remaining panels visualize each attack against the benign baseline.

**Attack timeline.** Everything involving `10.0.0.50`, bucketed into 2-minute intervals. The kill chain reads left to right: port scan, brute force, then DNS tunneling and bulk exfiltration, with a C2 beacon every minute for the rest of the hour. *(The clock times on this panel are 5 hours late. Packet-level verification found a timezone bug in the log pipeline; see [Investigation](#investigation).)*

![Attack timeline, port scan and brute force panels](screenshots/dashboard_2_timeline.png)

**Beacon, DNS and exfiltration.** The beacon interval holds flat at ~60 s across every check-in. `exfil-c2.com` labels average 39.8 characters against 6–10 for normal domains. On a log scale, the 1.4 MB exfiltration transfer sits more than two orders of magnitude above every benign flow.

![Beacon, DNS tunneling and exfiltration panels](screenshots/dashboard_3_beacon_dns_exfil.png)

To load it: in Splunk, create a new **Classic** dashboard, open **Source**, and paste in the XML.

---

## Investigation

Every alert was verified against the raw capture in Wireshark before being reported. The full write-up, with timeline, indicators of compromise, MITRE ATT&CK mapping and recommendations, is in **[`reports/incident_report.md`](reports/incident_report.md)**.

Two pieces of packet evidence that the SIEM could not show:

**The moment the attacker found a way in.** Of 1,090 scan probes, 1,089 were refused. One was accepted: at 09:30:00.011, `10.0.0.50` answered on port 22.

![SSH found open](screenshots/wireshark/ws_02b_ssh_port_found_open.jpg)

**The beacon's regularity, packet by packet.** With the time column set to "seconds since previous displayed packet," every one of the 55 check-ins arrives 59.1–61.4 seconds after the last. This is the same calculation the `streamstats` detection performs.

![Beacon intervals in Wireshark](screenshots/wireshark/ws_04_c2_beacon_intervals.jpg)

**Findings the SIEM missed:**
- **A visibility gap.** The attacker logged in at 09:41:48, but the first beacon didn't appear until 10:00. SSH is encrypted, so whatever happened in those 18 minutes (most likely installing the implant) is invisible on the network and would need host logs to confirm.
- **A pipeline bug.** Splunk displays every event 5 hours late. `pcap_to_logs.py` writes UTC timestamps without a timezone marker, and Splunk read them as Eastern time. Ordering and intervals are unaffected, so the detections are valid, but absolute times must come from the packets.

---

## Running it

Requires Python 3 and Scapy.

```bash
pip install -r requirements.txt
python generate_traffic.py     # writes lab.pcap
python pcap_to_logs.py         # writes conn.csv and dns.csv
```

The generator is seeded, so every run produces identical data. Load `conn.csv` and `dns.csv` into a Splunk index named `netlab` with sourcetypes `netlab:conn` and `netlab:dns`, then run the searches in `detections/`. `lab.pcap` opens directly in Wireshark.

---

## Repository layout

```
├── generate_traffic.py    Scapy traffic generator (benign baseline + 5 attacks)
├── pcap_to_logs.py        PCAP → conn.csv / dns.csv
├── detections/            The five SPL searches, each annotated with logic and MITRE mapping
├── dashboards/            Splunk SOC dashboard (Simple XML)
├── reports/               Incident response report (MITRE ATT&CK mapped)
├── screenshots/           Detection results, dashboard and Wireshark captures
├── lab.pcap               Generated capture
├── conn.csv, dns.csv      Generated logs
└── requirements.txt
```

---

## Limitations

- **Synthetic data.** I authored the attacks, so the detections are tuned to known behavior. Real traffic is noisier, and the thresholds would need tuning against a measured baseline and an acceptable false-positive rate.
- **Thresholds are empirical.** They sit in the clear gap between the benign and malicious populations in this dataset. They are not statistically validated.
- **Evasion.** A slow scan or a beacon with heavy jitter would slip past these searches. Next steps would be longer time windows, destination rarity, and payload-size consistency.
- **Search-time only.** The detections are not deployed as scheduled alerts, since Splunk Free does not support alerting.

## Roadmap

- [x] Traffic generator and log pipeline
- [x] Splunk ingestion
- [x] Five SPL detections
- [x] Multi-panel SOC dashboard
- [x] Wireshark packet-level forensics and incident report mapped to MITRE ATT&CK
- [ ] Fix the pipeline timezone bug (write timestamps with a `Z` suffix)
- [ ] Extend scan detection to horizontal sweeps; add payload-size consistency to the beacon detection
