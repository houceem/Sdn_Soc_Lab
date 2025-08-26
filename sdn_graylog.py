#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.topo import Topo
from mininet.log import setLogLevel
import time, os, json, socket, zlib

# ========================
# إعدادات Graylog (GELF/UDP)
# ========================
GRAYLOG_IP   = "127.0.0.1"
GRAYLOG_PORT = 12201

def send_gelf_to_graylog(payload: dict):
    try:
        data = json.dumps(payload).encode("utf-8")
        data = zlib.compress(data)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(data, (GRAYLOG_IP, GRAYLOG_PORT))
        sock.close()
    except Exception as e:
        print(f"[WARN] لم أستطع إرسال GELF إلى Graylog: {e}")

# ========================
# تجهيز مجلدات السجلات
# ========================
BASE_DIR = "/tmp/SDN_Hits"
os.makedirs(BASE_DIR, exist_ok=True)
LOG_FILE = os.path.join(BASE_DIR, "attack_log.txt")

# ========================
# التوبولوجي
# ========================
class MyTopo(Topo):
    def build(self):
        h1 = self.addHost('h1')
        h2 = self.addHost('h2')
        h3 = self.addHost('h3')
        h4 = self.addHost('h4')
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')

        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s2)
        self.addLink(h4, s3)
        self.addLink(s1, s2)
        self.addLink(s2, s3)
        self.addLink(s3, s1)

# ========================
# أدوات مساعدة
# ========================
def iface_peer_name(intf):
    try:
        link = intf.link
        if link is None:
            return None
        a, b = link.intf1, link.intf2
        peer = b if a.name == intf.name else a
        return peer.name
    except Exception:
        return None

def wait_for_file_growth(path, timeout=3, min_bytes=1):
    start = time.time()
    last = -1
    while time.time() - start < timeout:
        if os.path.exists(path):
            sz = os.path.getsize(path)
            if sz >= min_bytes and sz != last:
                return True
            last = sz
        time.sleep(0.2)
    return False

def start_tcpdump(node, iface, pcap_path, log_prefix):
    out_log = os.path.join(BASE_DIR, f"{log_prefix}_tcpdump.out.log")
    err_log = os.path.join(BASE_DIR, f"{log_prefix}_tcpdump.err.log")
    cmd = f"tcpdump -i {iface} -s 0 -nn -vvv -U -w {pcap_path}"
    print(f"[*] تشغيل tcpdump على {node.name}:{iface} -> {pcap_path}")
    proc = node.popen(cmd, stdout=open(out_log, "wb"), stderr=open(err_log, "wb"))
    if not wait_for_file_growth(pcap_path, timeout=3, min_bytes=24):
        print(f"[WARN] لا يوجد نمو في {pcap_path} حتى الآن (قد يكون طبيعي قبل الهجوم).")
    return proc

def stop_proc(proc):
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        pass
    time.sleep(1)

# ========================
# قائمة الهجمات
# ========================
ATTACKS = [
    {
        "name": "Nmap Scan",
        "attacker": "h1", "target": "h2",
        "cmd": "timeout 20s nmap -sS -T4 10.0.0.2 -p 1-200 -oN /tmp/SDN_Hits/nmap_scan.txt"
    },
    {
        "name": "Telnet Attempt",
        "attacker": "h3", "target": "h4",
        "cmd": "timeout 10s bash -lc \"(echo) | telnet 10.0.0.4 23 || true\""
    },
    {
        "name": "FTP Bruteforce (Hydra)",
        "attacker": "h1", "target": "h3",
        "cmd": "timeout 20s hydra -l testuser -p test 10.0.0.3 ftp -V -I -t 2 -f -o /tmp/SDN_Hits/hydra_ftp.log || true"
    },
    {
        "name": "DDoS SYN Flood",
        "attacker": "h1", "target": "h4",
        "cmd": "bash -lc 'if command -v hping3 >/dev/null 2>&1; "
               "then timeout 12s hping3 -S -p 80 --faster 10.0.0.4; "
               "else timeout 12s nping --tcp -p 80 --flags syn --rate 1000 -c 12000 10.0.0.4; fi'"
    },
]

# ========================
# التشغيل
# ========================
def run_lab():
    net = Mininet(
        topo=MyTopo(),
        controller=lambda name: RemoteController(name, ip='127.0.0.1', port=6653),
        link=TCLink, switch=OVSSwitch,
        autoSetMacs=True, autoStaticArp=True
    )

    print("*** بدء الشبكة")
    net.start()
    time.sleep(2)

    print("*** اختبار الاتصال: pingAll()")
    net.pingAll()  # يتأكد أن كل الأجهزة يمكنها الوصول لبعضها

    for atk in ATTACKS:
        print(f"\n=== بدء الهجمة: {atk['name']} ===")
        attacker = net.get(atk["attacker"])
        target   = net.get(atk["target"])
        attacker_ip = attacker.IP()
        target_ip   = target.IP()
        target_if   = str(target.defaultIntf())
        peer_if     = iface_peer_name(target.defaultIntf())
        peer_node   = None
        if peer_if:
            peer_node_name = peer_if.split('-')[0]
            try:
                peer_node = net.get(peer_node_name)
            except Exception:
                peer_node = None

        ts = time.strftime("%Y%m%d-%H%M%S")
        safe = atk['name'].replace(' ', '_')

        pcap_host = os.path.join(BASE_DIR, f"{safe}_{ts}_HOST_{target_if}.pcap")
        pcap_peer = os.path.join(BASE_DIR, f"{safe}_{ts}_SW_{peer_if}.pcap") if peer_if else None

        host_cap = start_tcpdump(target, target_if, pcap_host, f"{safe}_{ts}_HOST")
        peer_cap = None
        if peer_node and peer_if:
            peer_cap = start_tcpdump(peer_node, peer_if, pcap_peer, f"{safe}_{ts}_SW")

        time.sleep(2)

        print(f"[*] تنفيذ الأمر على {atk['attacker']}: {atk['cmd']}")
        start_t = time.time()
        attacker_output = attacker.cmd(atk["cmd"])
        dur = round(time.time() - start_t, 2)

        time.sleep(2)

        stop_proc(host_cap)
        if peer_cap:
            stop_proc(peer_cap)

        log_line = (f"{ts} | Attack={atk['name']} | Attacker={atk['attacker']}({attacker_ip}) "
                    f"-> Target={atk['target']}({target_ip}) | PCAP_HOST={pcap_host} "
                    f"| PCAP_SW={pcap_peer} | Duration={dur}s\n")
        with open(LOG_FILE, "a") as f:
            f.write(log_line)
        print(f"[+] تم حفظ PCAP وكتابة اللوج:\n    - {pcap_host}\n    - {pcap_peer if pcap_peer else '(لا يوجد منفذ سويتش)'}")

        gelf = {
            "version": "1.1", "host": "mininet-lab",
            "short_message": f"{atk['name']} from {atk['attacker']}->{atk['target']}",
            "full_message": attacker_output.strip()[:6000],
            "timestamp": time.time(),
            "level": 5,
            "_attack_name": atk["name"],
            "_attacker": atk["attacker"], "_attacker_ip": attacker_ip,
            "_target": atk["target"], "_target_ip": target_ip,
            "_pcap_host": pcap_host,
            "_pcap_switch": pcap_peer or "",
            "_duration_sec": dur,
            "_topology": "triangle_s1-s2-s3",
        }
        send_gelf_to_graylog(gelf)
        print("[→] أرسل الحدث إلى Graylog (GELF/UDP).")

        time.sleep(2)

    print("\n*** انتهت الهجمات. يمكنك التجربة يدويًا عبر CLI ثم اكتب 'exit' لإيقاف المختبر.")
    CLI(net)
    net.stop()
    print("*** تم إيقاف الشبكة.")

if __name__ == "__main__":
    setLogLevel("info")
    run_lab()
