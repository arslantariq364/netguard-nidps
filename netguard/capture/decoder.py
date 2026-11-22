"""Decode: open each header of a Scapy packet and copy out the fields rules need.

Layer by layer (proposal Figure 1):
  L2 Ethernet -> MAC addresses        L2 ARP  -> who claims which IP (ARP spoofing)
  L3 IP       -> IP addresses, TTL    L3 ICMP -> echo request = ping (flood / sweep)
  L4 TCP/UDP  -> ports and TCP flags (scan, SYN flood, SSH brute force)
  L7 payload  -> HTTP request text, FTP replies, DNS query name
"""

from __future__ import annotations

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from ..models import PacketSummary


def decode(pkt: Packet, iface: str | None = None, payload_bytes: int = 1024) -> PacketSummary | None:
    """Return a PacketSummary, or None for packets NetGuard does not analyse (e.g. IPv6)."""
    ts = float(pkt.time)
    s = PacketSummary(ts=ts, length=len(pkt), proto="OTHER", iface=iface or getattr(pkt, "sniffed_on", None))

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        s.src_mac = eth.src.lower() if eth.src else None
        s.dst_mac = eth.dst.lower() if eth.dst else None

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        s.proto = "ARP"
        s.arp_op = int(arp.op)
        s.arp_psrc = arp.psrc
        s.arp_hwsrc = str(arp.hwsrc).lower() if arp.hwsrc else None
        s.arp_pdst = arp.pdst
        s.src_ip = arp.psrc
        s.dst_ip = arp.pdst
        return s

    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    s.proto = "IP"
    s.src_ip = ip.src
    s.dst_ip = ip.dst
    s.ttl = int(ip.ttl)

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        s.proto = "TCP"
        s.sport = int(tcp.sport)
        s.dport = int(tcp.dport)
        s.tcp_flags = str(tcp.flags)
        s.payload = bytes(tcp.payload)[:payload_bytes]
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        s.proto = "UDP"
        s.sport = int(udp.sport)
        s.dport = int(udp.dport)
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname
            if isinstance(qname, bytes):
                qname = qname.decode(errors="replace")
            s.dns_qname = qname.rstrip(".")
        else:
            s.payload = bytes(udp.payload)[:payload_bytes]
    elif pkt.haslayer(ICMP):
        s.proto = "ICMP"
        s.icmp_type = int(pkt[ICMP].type)
    return s
