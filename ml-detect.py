#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os, time, glob, json, socket
from scapy.all import rdpcap, TCP, IP

# ========================
# إعدادات Graylog
# ========================
GRAYLOG_IP = "127.0.0.1"
GRAYLOG_PORT = 12201
PCAP_DIR = "/tmp/SDN_Hits"

def send_gelf(short_message, **fields):
    """إرسال رسالة GELF إلى Graylog"""
    msg = {
        "version": "1.1",
        "host": "sdn-lab-ml",
        "short_message": short_message,
        "_module": "ml_detector",
        "_dataset": "pcap_features"
    }
    for k, v in fields.items():
        msg["_" + k] = v
    data = json.dumps(msg).encode("utf-8")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(data, (GRAYLOG_IP, GRAYLOG_PORT))
    finally:
        sock.close()

# ========================
# استخراج الميزات من PCAP
# ========================
def extract_features(pcap_path):
    pkts = rdpcap(pcap_path)
    total = len(pkts)
    tcp_syn = tcp_synack = tcp_ack = 0
    dst_ports = set()
    telnet_pkts = 0
    ftp_pkts = 0
    syn_flood_pkts = 0
    flows = {}

    for p in pkts:
        if IP in p and TCP in p:
            dport = int(p[TCP].dport)
            sport = int(p[TCP].sport)
            flags = int(p[TCP].flags)

            dst_ports.add(dport)

            # SYN بدون ACK
            if (flags & 0x02) and not (flags & 0x10):
                tcp_syn += 1
                if dport == 80:
                    syn_flood_pkts += 1

            # SYN-ACK
            if (flags & 0x12) == 0x12:
                tcp_synack += 1

            # ACK خالص
            if (flags & 0x10) and not (flags & 0x02):
                tcp_ack += 1

            if dport == 23 or sport == 23:
                telnet_pkts += 1
            if dport == 21 or sport == 21:
                ftp_pkts += 1

            key = (p[IP].src, p[IP].dst, dport)
            flows[key] = flows.get(key, 0) + 1

    feats = {
        "total_pkts": total,
        "unique_dst_ports": len(dst_ports),
        "tcp_syn": tcp_syn,
        "tcp_synack": tcp_synack,
        "syn_to_synack_ratio": float(tcp_syn)/(tcp_synack+1),
        "telnet_pkts": telnet_pkts,
        "ftp_pkts": ftp_pkts,
        "syn_flood_pkts": syn_flood_pkts,
        "flows": len(flows)
    }
    return feats

# ========================
# كشف الهجمات
# ========================
def detect_attack(feats):
    # Nmap/Port Scan
    if feats["unique_dst_ports"] >= 2 and feats["tcp_syn"] >= 5 and feats["syn_to_synack_ratio"] > 2.0:
        return "scan_suspected"

    # Telnet brute
    if feats["telnet_pkts"] >= 2:
        return "telnet_bruteforce_suspected"

    # FTP brute
    if feats["ftp_pkts"] >= 2:
        return "ftp_bruteforce_suspected"

    # DDoS SYN Flood
    if feats["syn_flood_pkts"] >= 5:
        return "syn_flood_suspected"

    return "normal"

# ========================
# مراقبة ملفات PCAP
# ========================
def main():
    os.makedirs(PCAP_DIR, exist_ok=True)
    seen = set()

    print(f"[ML] Watching {PCAP_DIR} for new PCAP files...")
    while True:
        for pcap in sorted(glob.glob(os.path.join(PCAP_DIR, "*.pcap"))):
            if pcap in seen:
                continue
            seen.add(pcap)

            try:
                feats = extract_features(pcap)
                detection = detect_attack(feats)
                base = os.path.basename(pcap)
                send_gelf(
                    f"ML detection for {base}: {detection}",
                    pcap_path=pcap,
                    detection=detection,
                    **feats
                )
                print(f"[ML] {base}: {detection} | feats={feats}")
            except Exception as e:
                send_gelf(
                    f"ML error for {pcap}: {type(e).__name__}",
                    pcap_path=pcap,
                    error=str(e)
                )
        time.sleep(3)

# ========================
# Main
# ========================
if __name__ == "__main__":
    main()
