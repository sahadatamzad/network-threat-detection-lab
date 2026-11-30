#!/usr/bin/env python3
"""
pcap_to_logs.py  --  Network Threat Detection & Hunting Lab
===========================================================

The log-extraction pipeline. Splunk *can* read raw packets, but real SOCs
don't ship PCAP to a SIEM -- a network sensor (Zeek/Corelett, Suricata, a
firewall) emits structured METADATA and that is what gets indexed. This
script plays the role of that sensor: it reads lab.pcap and writes two tidy
CSV logs that model exactly that kind of metadata.

Outputs:
  conn.csv  -- one row per TCP flow (the 4-tuple), with byte/packet counts,
               duration, and the TCP flags seen. This is the Zeek conn.log
               equivalent and drives 4 of the 5 detections.
  dns.csv   -- one row per DNS query, with the queried name, its length and
               the length of the longest label. Drives DNS-tunnel detection.

Why flows, not packets? Because the detections are about BEHAVIOUR
(how many ports, how regular the interval, how many bytes out) -- behaviour
lives at the flow level, not in individual packets. Aggregating here keeps
the Splunk searches simple and fast.

Usage:
    python pcap_to_logs.py                 # reads ./lab.pcap
    python pcap_to_logs.py --pcap lab.pcap --outdir .
"""

import argparse
import csv
import datetime as dt

from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR

# ---------------------------------------------------------------------------

def flag_str(tcp) -> str:
    """Human-readable TCP flags, e.g. 'S', 'SA', 'PA'."""
    return str(tcp.flags)

def iso(ts: float) -> str:
    """Epoch -> ISO8601 string Splunk parses cleanly as _time."""
    return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]

# ---------------------------------------------------------------------------

def build_logs(pcap_path: str, outdir: str):
    print(f"[*] Reading {pcap_path} ...")
    pkts = rdpcap(pcap_path)
    print(f"[*] {len(pkts)} packets loaded")

    # --- aggregate TCP packets into flows keyed by the 4-tuple -------------
    # We key on (src, sport, dst, dport) so each direction of a conversation
    # is tracked, then fold the two directions together at the end.
    flows = {}          # key -> dict of running stats
    dns_rows = []

    for p in pkts:
        if IP not in p:
            continue
        ip = p[IP]
        ts = float(p.time)

        if TCP in p:
            t = p[TCP]
            key = (ip.src, int(t.sport), ip.dst, int(t.dport))
            f = flows.get(key)
            if f is None:
                f = flows[key] = {
                    "src": ip.src, "sport": int(t.sport),
                    "dst": ip.dst, "dport": int(t.dport),
                    "first": ts, "last": ts,
                    "pkts": 0, "bytes": 0, "flags": set(),
                }
            f["last"] = ts
            f["pkts"] += 1
            # payload bytes (exclude headers) -> the exfil signal
            payload = len(t.payload) if t.payload else 0
            f["bytes"] += payload
            f["flags"].add(flag_str(t))

        elif UDP in p and DNS in p and p[DNS].qr == 0:   # DNS *queries* only
            q = p[DNSQR].qname.decode(errors="ignore").rstrip(".")
            longest_label = max((len(l) for l in q.split(".")), default=0)
            dns_rows.append({
                "_time": iso(ts),
                "src": ip.src,
                "dst": ip.dst,
                "query": q,
                "query_length": len(q),
                "longest_label": longest_label,
                "qtype": "A",
            })

    # --- collapse bidirectional flows -------------------------------------
    # A -> B and B -> A are the same conversation. We merge so each row is one
    # connection initiated by the client, with bytes counted per direction.
    merged = {}
    for (src, sport, dst, dport), f in flows.items():
        # canonical client->server orientation: the side that sent the SYN.
        is_client = "S" in f["flags"] and "SA" not in f["flags"]
        if is_client:
            ckey = (src, sport, dst, dport)
            m = merged.setdefault(ckey, _blank_flow(src, sport, dst, dport))
            m["bytes_out"] += f["bytes"]
            m["pkts"] += f["pkts"]
            m["first"] = min(m["first"], f["first"])
            m["last"] = max(m["last"], f["last"])
            m["flags"] |= f["flags"]
        else:
            # server side -> attribute to the matching client flow
            ckey = (dst, dport, src, sport)
            m = merged.setdefault(ckey, _blank_flow(dst, dport, src, sport))
            m["bytes_in"] += f["bytes"]
            m["pkts"] += f["pkts"]
            m["first"] = min(m["first"], f["first"])
            m["last"] = max(m["last"], f["last"])
            m["flags"] |= f["flags"]

    # --- write conn.csv ----------------------------------------------------
    conn_path = f"{outdir}/conn.csv"
    with open(conn_path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["_time", "src", "src_port", "dest", "dest_port",
                    "proto", "pkts", "bytes_out", "bytes_in", "bytes_total",
                    "duration", "flags"])
        for m in sorted(merged.values(), key=lambda x: x["first"]):
            dur = round(m["last"] - m["first"], 3)
            w.writerow([
                iso(m["first"]), m["src"], m["sport"], m["dst"], m["dport"],
                "tcp", m["pkts"], m["bytes_out"], m["bytes_in"],
                m["bytes_out"] + m["bytes_in"], dur,
                "|".join(sorted(m["flags"])),
            ])
    print(f"[+] Wrote {len(merged)} flows -> {conn_path}")

    # --- write dns.csv -----------------------------------------------------
    dns_path = f"{outdir}/dns.csv"
    with open(dns_path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["_time", "src", "dst", "query",
                                           "query_length", "longest_label",
                                           "qtype"])
        w.writeheader()
        w.writerows(dns_rows)
    print(f"[+] Wrote {len(dns_rows)} DNS queries -> {dns_path}")


def _blank_flow(src, sport, dst, dport):
    return {"src": src, "sport": sport, "dst": dst, "dport": dport,
            "bytes_out": 0, "bytes_in": 0, "pkts": 0,
            "first": float("inf"), "last": 0.0, "flags": set()}


def main():
    ap = argparse.ArgumentParser(description="Extract Splunk-ready logs from a PCAP.")
    ap.add_argument("--pcap", default="lab.pcap")
    ap.add_argument("--outdir", default=".")
    args = ap.parse_args()
    build_logs(args.pcap, args.outdir)


if __name__ == "__main__":
    main()
