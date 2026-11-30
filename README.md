# Network Threat Detection & Hunting Lab

A self-contained blue-team lab: generate realistic network traffic with five
embedded attacks, ship it through a log pipeline into Splunk, write detections
for each attack, and run a forensic investigation that traces every alert back
to a single compromised host.

**Stack:** Python (Scapy), Wireshark, Splunk (SIEM), SPL, MITRE ATT&CK

---

## The scenario

One internal workstation — `10.0.0.50` — gets compromised and the whole
attack chain runs through it:

| # | Attack | Who → Who | MITRE ATT&CK |
|---|--------|-----------|--------------|
| 1 | Port scan | attacker `203.0.113.37` → subnet | T1595 / T1046 |
| 2 | SSH brute force | attacker → `10.0.0.50:22` | T1110 |
| 3 | C2 beaconing | `10.0.0.50` → C2 (low jitter) | T1071 / T1571 |
| 4 | DNS tunneling | `10.0.0.50` → `data.exfil-c2.com` | T1048.003 / T1071.004 |
| 5 | Data exfiltration | `10.0.0.50` → `198.51.100.23` | T1041 / T1048 |

Correlating the five detections, every one points at `10.0.0.50`. That is the
incident-response conclusion the lab is designed to let you reach on your own.

---

## Pipeline

```
generate_traffic.py  →  lab.pcap  →  pcap_to_logs.py  →  conn.csv + dns.csv  →  Splunk  →  detections + dashboard  →  IR report
```

---

## Project phases

- [x] **Phase 1** — PCAP generator (`generate_traffic.py`)
- [x] **Phase 2** — Log pipeline (`pcap_to_logs.py`)
- [ ] **Phase 3** — Splunk install + data onboarding
- [ ] **Phase 4** — 5 SPL detections (incl. streamstats beacon analytic)
- [ ] **Phase 5** — Multi-panel SOC dashboard
- [ ] **Phase 6** — Wireshark forensics + IR report (MITRE ATT&CK)

---

## Phase 0 — Set up (Windows)

**1. Install Python 3.** Download from <https://python.org/downloads/>. In the
installer, **check "Add python.exe to PATH"** before clicking Install.

Verify in a new PowerShell window:
```powershell
python --version
```

**2. Get the project folder.** Put `generate_traffic.py`, `pcap_to_logs.py`,
and `requirements.txt` in a folder, e.g. `C:\net-threat-lab`. Then:
```powershell
cd C:\net-threat-lab
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```
Your prompt should now start with `(venv)`.

> **No Npcap needed for the scripts.** Scapy needs Npcap only to sniff or send
> on a live network card. This lab never touches a live interface — it only
> *writes* and *reads* `.pcap` files — so plain `pip install scapy` is all the
> scripts need. (Install Npcap anyway when you install Wireshark, so Wireshark
> can dissect the capture cleanly.)

---

## Phase 1 — Generate the traffic

```powershell
python generate_traffic.py
```
Writes `lab.pcap` (~12,000 packets). The `--seed` flag makes it reproducible;
`--out` changes the filename.

Open `lab.pcap` in **Wireshark** and poke around — you should see ordinary
HTTPS/DNS traffic with the attacks mixed in. Useful display filters:

| Goal | Wireshark filter |
|------|------------------|
| See the port scan | `ip.src == 203.0.113.37 && tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| See SSH brute force | `ip.dst == 10.0.0.50 && tcp.port == 22` |
| See the C2 beacon | `ip.src == 10.0.0.50 && ip.dst == 203.0.113.37` |
| See DNS tunneling | `dns.qry.name contains "exfil-c2"` |
| See the exfil | `ip.src == 10.0.0.50 && ip.dst == 198.51.100.23` |

---

## Phase 2 — Extract the logs

```powershell
python pcap_to_logs.py
```
Writes two Splunk-ready CSVs:

- **`conn.csv`** — one row per TCP flow: `_time, src, src_port, dest,
  dest_port, proto, pkts, bytes_out, bytes_in, bytes_total, duration, flags`
- **`dns.csv`** — one row per DNS query: `_time, src, dst, query,
  query_length, longest_label, qtype`

### What good output looks like

Roughly:
```
conn flows:  ~1,960      dns queries:  ~780
```
Spot-checks that confirm the attacks survived into the logs:

| Attack | Expected signal in the CSV |
|--------|----------------------------|
| Port scan | `203.0.113.37` has ~209 distinct `dest_port` values; no benign host exceeds ~2 |
| SSH brute force | ~160 flows `203.0.113.37 → 10.0.0.50` on `dest_port 22` |
| C2 beacon | 55 flows `10.0.0.50 → 203.0.113.37:443`, ~60 s apart, interval stdev < 1 s |
| DNS tunnel | 180 queries `10.0.0.50 → *.exfil-c2.com`, `longest_label` up to 50 |
| Data exfil | one flow `10.0.0.50 → 198.51.100.23:443` with ~1.4 M `bytes_out` |

Once your numbers look like this, you're ready for Phase 3 (Splunk).

---

## Files

| File | Purpose |
|------|---------|
| `generate_traffic.py` | Scapy PCAP generator — benign baseline + 5 attacks |
| `pcap_to_logs.py` | Log-extraction pipeline — PCAP → `conn.csv` + `dns.csv` |
| `requirements.txt` | Python dependencies (Scapy) |
| `lab.pcap` | Generated capture (created by Phase 1) |
| `conn.csv`, `dns.csv` | Generated logs (created by Phase 2) |
