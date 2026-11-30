#!/usr/bin/env python3
"""
generate_traffic.py  --  Network Threat Detection & Hunting Lab
================================================================

Builds a single PCAP that contains a realistic baseline of BENIGN network
traffic with FIVE attacks woven into it. Every attack is tied to one
compromised internal host (10.0.0.50) so that correlating the alerts later
points at a single machine -- the core of the incident-response story.

Attacks embedded (each tagged with its MITRE ATT&CK technique):
  1. Port scan ........ external attacker -> internal subnet   (T1595 / T1046)
  2. SSH brute force .. external attacker -> 10.0.0.50:22       (T1110)
  3. C2 beaconing ..... 10.0.0.50 -> attacker C2 (low jitter)   (T1071 / T1571)
  4. DNS tunneling .... 10.0.0.50 -> malicious domain           (T1048.003 / T1071.004)
  5. Data exfiltration  10.0.0.50 -> external host (bulk out)   (T1041 / T1048)

Output: lab.pcap  (open in Wireshark; feed to pcap_to_logs.py for Splunk)

Usage:
    python generate_traffic.py            # writes ./lab.pcap
    python generate_traffic.py --out x.pcap --seed 42
"""

import argparse
import random
import string
import time

from scapy.all import (
    Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, wrpcap,
)

# ---------------------------------------------------------------------------
# NETWORK MODEL
# ---------------------------------------------------------------------------
# Keeping the "cast of characters" in one place makes the whole script
# readable and makes it trivial to explain who is who in an interview.

GATEWAY_IP   = "10.0.0.1"          # also acts as internal DNS resolver
VICTIM_IP    = "10.0.0.50"         # <-- the single compromised host
ATTACKER_IP  = "203.0.113.37"      # external attacker + C2 server
EXFIL_IP     = "198.51.100.23"     # external drop site for bulk exfiltration
EXFIL_DOMAIN = "data.exfil-c2.com" # authoritative domain used for DNS tunneling

# A handful of ordinary internal workstations that generate benign noise.
BENIGN_HOSTS = [f"10.0.0.{n}" for n in range(10, 41)]      # .10 - .40

# A few ordinary public servers the office talks to (web, etc.).
BENIGN_SERVERS = ["93.184.216.34", "142.250.72.78", "151.101.0.81",
                  "104.16.132.229", "140.82.121.4"]

# Stable MAC addresses per host so the PCAP looks like one real L2 segment.
def _mac(seed: str) -> str:
    random.seed(seed)
    return "02:00:00:%02x:%02x:%02x" % (
        random.randint(0, 255), random.randint(0, 255), random.randint(0, 255))

MACS = {ip: _mac(ip) for ip in
        [GATEWAY_IP, VICTIM_IP, ATTACKER_IP, EXFIL_IP] + BENIGN_HOSTS}
def mac_for(ip: str) -> str:
    # External hosts all appear to arrive via the gateway's MAC (as they would
    # through a router), internal hosts use their own.
    return MACS.get(ip, MACS[GATEWAY_IP])

# ---------------------------------------------------------------------------
# A small helper that stamps each packet with a real timestamp.
# ---------------------------------------------------------------------------
# Scapy lets us set packet.time directly. Giving every packet a sensible
# time is what makes beaconing INTERVALS real -- the beacon detection later
# depends on the spacing between packets, so this matters.

PACKETS = []          # the growing list of (timestamped) packets
BASE_TS = time.mktime(time.strptime("2026-01-15 09:00:00", "%Y-%m-%d %H:%M:%S"))

def emit(pkt, ts):
    """Attach a timestamp and append the packet to the capture."""
    pkt.time = ts
    PACKETS.append(pkt)

def eth(src_ip, dst_ip):
    return Ether(src=mac_for(src_ip), dst=mac_for(dst_ip))

# ---------------------------------------------------------------------------
# TCP flow helper -- a realistic 3-way handshake + data + teardown.
# ---------------------------------------------------------------------------
# Modeling real handshakes (SYN, SYN-ACK, ACK ... FIN) makes the capture look
# authentic in Wireshark and gives the flow a measurable byte count and
# duration, which the exfil and brute-force detections rely on.

def tcp_flow(src, dst, dport, ts, payload_out=b"", payload_in=b"",
             sport=None, gap=0.002, teardown=True):
    """Emit one complete TCP conversation. Returns the end timestamp."""
    sport = sport or random.randint(1024, 65535)
    seq_c = random.randint(1000, 1_000_000)   # client ISN
    seq_s = random.randint(1000, 1_000_000)   # server ISN
    t = ts

    # --- handshake ---
    emit(eth(src, dst)/IP(src=src, dst=dst)/TCP(sport=sport, dport=dport,
          flags="S", seq=seq_c), t);                      t += gap
    emit(eth(dst, src)/IP(src=dst, dst=src)/TCP(sport=dport, dport=sport,
          flags="SA", seq=seq_s, ack=seq_c + 1), t);       t += gap
    emit(eth(src, dst)/IP(src=src, dst=dst)/TCP(sport=sport, dport=dport,
          flags="A", seq=seq_c + 1, ack=seq_s + 1), t);    t += gap

    # --- data out (client -> server) ---
    if payload_out:
        emit(eth(src, dst)/IP(src=src, dst=dst)/TCP(sport=sport, dport=dport,
              flags="PA", seq=seq_c + 1, ack=seq_s + 1)/Raw(payload_out), t)
        seq_c += len(payload_out);                         t += gap

    # --- data in (server -> client) ---
    if payload_in:
        emit(eth(dst, src)/IP(src=dst, dst=src)/TCP(sport=dport, dport=sport,
              flags="PA", seq=seq_s + 1, ack=seq_c + 1)/Raw(payload_in), t)
        seq_s += len(payload_in);                          t += gap

    # --- teardown ---
    if teardown:
        emit(eth(src, dst)/IP(src=src, dst=dst)/TCP(sport=sport, dport=dport,
              flags="FA", seq=seq_c + 1, ack=seq_s + 1), t); t += gap
        emit(eth(dst, src)/IP(src=dst, dst=src)/TCP(sport=dport, dport=sport,
              flags="FA", seq=seq_s + 1, ack=seq_c + 2), t); t += gap
    return t

def dns_query(src, qname, ts, qtype="A", answer="93.184.216.34",
              resolver=GATEWAY_IP):
    """Emit a DNS query + response pair."""
    sport = random.randint(1024, 65535)
    txid = random.randint(0, 65535)
    emit(eth(src, resolver)/IP(src=src, dst=resolver)/UDP(sport=sport, dport=53)/
         DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype=qtype)), ts)
    emit(eth(resolver, src)/IP(src=resolver, dst=src)/UDP(sport=53, dport=sport)/
         DNS(id=txid, qr=1, rd=1, ra=1, qd=DNSQR(qname=qname, qtype=qtype),
             an=DNSRR(rrname=qname, type=qtype, rdata=answer, ttl=300)),
         ts + 0.004)

# ===========================================================================
# BENIGN BASELINE
# ===========================================================================
# This is the "noise" the attacks hide in. A detection that only works on a
# clean capture isn't worth much -- the baseline is what proves the SPL is
# selective, not just matching everything.

def generate_benign(n_web=700, n_dns=600):
    """Ordinary web browsing + DNS lookups spread across the workday."""
    t = BASE_TS
    domains = ["example.com", "google.com", "fastly.net", "cloudflare.com",
               "github.com", "microsoft.com", "wikipedia.org", "office.com"]

    # Web sessions: random internal host -> random public server on 443/80.
    for _ in range(n_web):
        src = random.choice(BENIGN_HOSTS)
        dst = random.choice(BENIGN_SERVERS)
        dport = random.choice([443, 443, 443, 80])         # mostly HTTPS
        # a small request and a larger response, like a real page load
        req = bytes(random.randint(120, 400))
        resp = bytes(random.randint(800, 3000))
        tcp_flow(src, dst, dport, t, payload_out=req, payload_in=resp)
        t += random.uniform(0.5, 6.0)                      # spread over time

    # DNS lookups from ordinary hosts to the internal resolver.
    t = BASE_TS
    for _ in range(n_dns):
        src = random.choice(BENIGN_HOSTS)
        name = random.choice(domains) + "."
        dns_query(src, name, t)
        t += random.uniform(0.8, 8.0)

# ===========================================================================
# ATTACK 1 -- PORT SCAN   (MITRE T1595 Active Scanning / T1046)
# ===========================================================================
# External attacker sends bare SYNs to many ports across several internal
# hosts in a short window. Closed ports answer RST; the open SSH port on the
# victim answers SYN-ACK. Signature: one source touching MANY distinct ports.

def generate_port_scan():
    t = BASE_TS + 1800                        # ~30 min into the day
    targets = ["10.0.0.50", "10.0.0.51", "10.0.0.52", "10.0.0.10", "10.0.0.20"]
    ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995,
             1433, 3306, 3389, 5900, 8080, 8443] + list(range(1, 200))
    sport = random.randint(1024, 65535)
    for dst in targets:
        for dport in ports:
            emit(eth(ATTACKER_IP, dst)/IP(src=ATTACKER_IP, dst=dst)/
                 TCP(sport=sport, dport=dport, flags="S"), t)
            # victim's open SSH port answers SYN-ACK; everything else RST
            if dst == VICTIM_IP and dport == 22:
                emit(eth(dst, ATTACKER_IP)/IP(src=dst, dst=ATTACKER_IP)/
                     TCP(sport=22, dport=sport, flags="SA"), t + 0.001)
            else:
                emit(eth(dst, ATTACKER_IP)/IP(src=dst, dst=ATTACKER_IP)/
                     TCP(sport=dport, dport=sport, flags="RA"), t + 0.001)
            t += 0.01                          # fast scan

# ===========================================================================
# ATTACK 2 -- SSH BRUTE FORCE   (MITRE T1110 Brute Force)
# ===========================================================================
# Having found SSH open, the attacker hammers 10.0.0.50:22 with many short
# login attempts. Signature: many connections to dport 22 from one source in
# a short window; the final (successful) attempt transfers more bytes.

def generate_ssh_bruteforce(attempts=160):
    t = BASE_TS + 2400                         # ~40 min in
    for i in range(attempts):
        success = (i == attempts - 1)          # last attempt "succeeds"
        # failed attempts are tiny; the success exchanges a real session
        out = bytes(random.randint(20, 60))
        inp = bytes(random.randint(900, 1500)) if success else bytes(random.randint(20, 60))
        tcp_flow(ATTACKER_IP, VICTIM_IP, 22, t, payload_out=out, payload_in=inp)
        t += random.uniform(0.3, 1.1)

# ===========================================================================
# ATTACK 3 -- C2 BEACONING   (MITRE T1071 / T1571)
# ===========================================================================
# The compromised host now "phones home" on a near-fixed interval. Real
# malware adds a little jitter; this beacon uses ~60s +/- a tiny amount, so
# the INTERVAL REGULARITY (low standard deviation of the gaps) is the tell.
# This is the signature the streamstats SPL analytic is built to catch.

def generate_c2_beacon(beacons=55, interval=60.0, jitter=1.5):
    t = BASE_TS + 3600                         # starts 1h in
    for _ in range(beacons):
        out = bytes(random.randint(80, 140))   # small check-in
        inp = bytes(random.randint(100, 200))  # small tasking response
        tcp_flow(VICTIM_IP, ATTACKER_IP, 443, t, payload_out=out, payload_in=inp)
        t += interval + random.uniform(-jitter, jitter)   # LOW jitter

# ===========================================================================
# ATTACK 4 -- DNS TUNNELING   (MITRE T1048.003 / T1071.004)
# ===========================================================================
# Data is smuggled out inside DNS query names: long, high-entropy subdomains
# of a single attacker-controlled domain. Signature: many unique, unusually
# long subdomains under one parent domain from one host.

def generate_dns_tunnel(queries=180):
    t = BASE_TS + 3700
    alphabet = string.ascii_lowercase + string.digits
    for _ in range(queries):
        # 30-50 char random label = chunk of exfiltrated data, base32-ish
        label = "".join(random.choice(alphabet) for _ in range(random.randint(30, 50)))
        qname = f"{label}.{EXFIL_DOMAIN}."
        dns_query(VICTIM_IP, qname, t, qtype="A", answer="203.0.113.37")
        t += random.uniform(0.2, 0.9)

# ===========================================================================
# ATTACK 5 -- DATA EXFILTRATION   (MITRE T1041 / T1048)
# ===========================================================================
# A large, one-directional bulk transfer from the victim to an external drop
# site. Signature: a single flow (or host) pushing far more bytes OUTBOUND
# than anything in the baseline.

def generate_exfil(chunks=1000, chunk_size=1400):
    t = BASE_TS + 4200
    sport = random.randint(1024, 65535)
    seq = random.randint(1000, 1_000_000)
    # handshake
    emit(eth(VICTIM_IP, EXFIL_IP)/IP(src=VICTIM_IP, dst=EXFIL_IP)/
         TCP(sport=sport, dport=443, flags="S", seq=seq), t); t += 0.002
    emit(eth(EXFIL_IP, VICTIM_IP)/IP(src=EXFIL_IP, dst=VICTIM_IP)/
         TCP(sport=443, dport=sport, flags="SA", seq=1, ack=seq + 1), t); t += 0.002
    seq += 1
    # bulk data out
    for _ in range(chunks):
        data = bytes(chunk_size)
        emit(eth(VICTIM_IP, EXFIL_IP)/IP(src=VICTIM_IP, dst=EXFIL_IP)/
             TCP(sport=sport, dport=443, flags="PA", seq=seq, ack=1)/Raw(data), t)
        seq += chunk_size
        emit(eth(EXFIL_IP, VICTIM_IP)/IP(src=EXFIL_IP, dst=VICTIM_IP)/
             TCP(sport=443, dport=sport, flags="A", seq=1, ack=seq), t + 0.001)
        t += random.uniform(0.01, 0.04)

# ===========================================================================
# MAIN
# ===========================================================================

def main():
    ap = argparse.ArgumentParser(description="Generate the threat-lab PCAP.")
    ap.add_argument("--out", default="lab.pcap", help="output pcap path")
    ap.add_argument("--seed", type=int, default=1337, help="RNG seed (reproducible)")
    args = ap.parse_args()

    random.seed(args.seed)

    print("[*] Generating benign baseline ...")
    generate_benign()
    print("[*] Injecting attack 1/5: port scan ...")
    generate_port_scan()
    print("[*] Injecting attack 2/5: SSH brute force ...")
    generate_ssh_bruteforce()
    print("[*] Injecting attack 3/5: C2 beaconing ...")
    generate_c2_beacon()
    print("[*] Injecting attack 4/5: DNS tunneling ...")
    generate_dns_tunnel()
    print("[*] Injecting attack 5/5: data exfiltration ...")
    generate_exfil()

    # Scapy writes packets in list order; sort by time so the capture is
    # chronological (how a real sensor would record it).
    PACKETS.sort(key=lambda p: p.time)
    wrpcap(args.out, PACKETS)

    print(f"\n[+] Wrote {len(PACKETS)} packets to {args.out}")
    print(f"    Compromised host : {VICTIM_IP}")
    print(f"    Attacker / C2    : {ATTACKER_IP}")
    print(f"    Exfil drop site  : {EXFIL_IP}")

if __name__ == "__main__":
    main()
