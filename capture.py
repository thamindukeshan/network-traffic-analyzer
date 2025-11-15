from scapy.all import AsyncSniffer, IP, get_if_list
try:
    from scapy.arch.windows import get_windows_if_list
except ImportError:
    get_windows_if_list = None

from datetime import datetime
from queue import Queue
import csv
import signal
import sys
import time


packet_q = Queue()
FILTER = "ip"or "tcp" or"udp"           
CSV_FILE = "captured_packets.csv"
PACKETS_PER_IFACE = 0      
CAPTURE_TIMEOUT = None     

def iface_sniffer(iface, packet_q, bpf_filter='ip'):
    """
    Starts an AsyncSniffer for a single interface.
    Returns the AsyncSniffer object (so we can stop it later).
    """
    def _process(pkt):
        if IP in pkt:
            info = {
                'time': datetime.fromtimestamp(pkt.time).strftime('%Y-%m-%d %H:%M:%S'),
                'iface': iface,
                'src': pkt[IP].src,
                'dst': pkt[IP].dst,
                'proto': pkt[IP].proto,
                'len': len(pkt)
            }
            packet_q.put(info)
            print(f"[{info['iface']}] {info['time']} {info['src']} -> {info['dst']} proto={info['proto']} len={info['len']}")

    sniffer = AsyncSniffer(iface=iface, prn=_process, filter=bpf_filter)
    sniffer.start()
    return sniffer

def get_interface_map():
    """Return list of tuples (iface_name, iface_description)"""
    try:
        win_ifaces = get_windows_if_list()
        return [(i['name'], i.get('description','')) for i in win_ifaces]
    except Exception:
        return [(name, "") for name in get_if_list()]

def main():
    try:
        with open(CSV_FILE, 'x', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['timestamp','iface_name','iface_desc','src','dst','proto','length'])
    except FileExistsError:
        pass  

    iface_map = get_interface_map()
    sniff_ifaces = [n for n,d in iface_map if not any(x in n.lower() for x in ("loopback","lo","pseudo"))]
    if not sniff_ifaces:
        sniff_ifaces = [n for n,d in iface_map]

    print("\nWill start sniffers on these interfaces:")
    for n in sniff_ifaces:
        print(" ", n)
    print("\nPress Ctrl+C to stop.\n")

    sniffers = [iface_sniffer(iface, packet_q, FILTER) for iface in sniff_ifaces]

    collected = []

    def signal_handler(sig, frame):
        print("\nCtrl+C detected, stopping sniffers...")
        for sniffer in sniffers:
            sniffer.stop()
        print("All sniffers stopped. Saving packets to CSV...")

        with open(CSV_FILE, 'a', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            for pkt in collected:
                writer.writerow([
                    pkt['time'],
                    pkt['iface'],
                    "",  
                    pkt['src'],
                    pkt['dst'],
                    pkt['proto'],
                    pkt['len']
                ])
        print(f"Saved {len(collected)} packets to {CSV_FILE}")
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    while True:
        try:
            pkt = packet_q.get(timeout=1)
            collected.append(pkt)
            if len(collected) and len(collected) % 50 == 0:
                print(f"Collected {len(collected)} packets so far.")
        except Exception:
            pass

if __name__ == "__main__":
    main()
