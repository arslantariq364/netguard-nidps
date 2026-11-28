"""Generate packet-tracer/netguard.pkt (proposal Figure 6) without clicking through Packet Tracer.

A .pkt file is XML, compressed and encrypted (Twofish/EAX, see ptcrypt.py). This script takes
device templates from the sample files that ship with Packet Tracer, builds the NetGuard network
from them (13 devices, 12 cables, every IP address, the router/switch running-configs taken from
configs/*.txt, VLANs, DNS records, FTP user) and writes an encrypted .pkt that Packet Tracer opens.

    python3 packet-tracer/generate_pkt.py --pt-root <extracted AppImage>/opt/pt [--copy ~/netguard.pkt]

<pt-root> is the folder that holds Packet Tracer's "saves" directory, e.g. after
    /opt/pt/packettracer.AppImage --appimage-extract      (gives squashfs-root/opt/pt)
"""

from __future__ import annotations

import argparse
import copy
import random
import re
import shutil
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ptcrypt import pt_decrypt, pt_encrypt  # noqa: E402

BASE = "saves/01 Networking/IPv6/ipv6_prefix_delegation.pkt"                  # 7.3.1: 2911, 2960-24TT, PC-PT
SERVER_SRC = "saves/01 Networking/IPv6/netsh_interface_ipv6_show_neighbors.pkt"  # 7.3.1: Server-PT

# name, template model, logical x, y   (README topology, left = Internet, bottom = campus)
DEVICES = [
    ("Attacker", "PC-PT", 40, 70), ("Public-Server", "Server-PT", 40, 250),
    ("SW-Internet", "2960-24TT", 150, 160), ("ISP", "2911", 285, 160), ("R2", "2911", 425, 160),
    ("R1", "2911", 565, 160), ("SWCore", "2960-24TT", 690, 245),
    ("Office-PC1", "PC-PT", 430, 330), ("Office-PC2", "PC-PT", 520, 330),
    ("Web", "Server-PT", 625, 330), ("FTP", "Server-PT", 715, 330), ("DNS", "Server-PT", 805, 330),
    ("NetGuard", "PC-PT", 900, 330),
]
LINKS = [  # README "Cable them" table; router-to-router links are crossover
    ("ISP", "GigabitEthernet0/0", "R2", "GigabitEthernet0/1", "eCrossOver"),
    ("ISP", "GigabitEthernet0/1", "SW-Internet", "GigabitEthernet0/1", "eStraightThrough"),
    ("Attacker", "FastEthernet0", "SW-Internet", "FastEthernet0/1", "eStraightThrough"),
    ("Public-Server", "FastEthernet0", "SW-Internet", "FastEthernet0/2", "eStraightThrough"),
    ("R2", "GigabitEthernet0/0", "R1", "GigabitEthernet0/0", "eCrossOver"),
    ("R1", "GigabitEthernet0/1", "SWCore", "GigabitEthernet0/1", "eStraightThrough"),
    ("Office-PC1", "FastEthernet0", "SWCore", "FastEthernet0/1", "eStraightThrough"),
    ("Office-PC2", "FastEthernet0", "SWCore", "FastEthernet0/2", "eStraightThrough"),
    ("Web", "FastEthernet0", "SWCore", "FastEthernet0/11", "eStraightThrough"),
    ("FTP", "FastEthernet0", "SWCore", "FastEthernet0/12", "eStraightThrough"),
    ("DNS", "FastEthernet0", "SWCore", "FastEthernet0/13", "eStraightThrough"),
    ("NetGuard", "FastEthernet0", "SWCore", "FastEthernet0/16", "eStraightThrough"),
]
HOSTS = {  # README "Configure end devices": ip, mask, gateway, dns (None = DHCP)
    "Office-PC1": None, "Office-PC2": None,
    "Web": ("172.16.0.66", "255.255.255.240", "172.16.0.65", "172.16.0.68"),
    "FTP": ("172.16.0.67", "255.255.255.240", "172.16.0.65", "172.16.0.68"),
    "DNS": ("172.16.0.68", "255.255.255.240", "172.16.0.65", ""),
    "NetGuard": ("172.16.0.82", "255.255.255.248", "172.16.0.81", "172.16.0.68"),
    "Attacker": ("198.51.100.50", "255.255.255.0", "198.51.100.1", ""),
    "Public-Server": ("198.51.100.10", "255.255.255.0", "198.51.100.1", ""),
}
DNS_RECORDS = [("www.netguard.lab", "172.16.0.66"), ("ftp.netguard.lab", "172.16.0.67")]
FTP_USER = ("admin", "N3tGuard-Lab!", "RWDNL")
VLANS = [(10, "OFFICE"), (20, "DMZ"), (30, "MONITORING")]
NOTES = [  # text labels on the logical workspace
    ("Internet 198.51.100.0/24", 20, 20),
    ("WAN 203.0.113.0/29", 285, 112),
    ("OSPF area 0, 172.16.0.88/30", 450, 112),
    ("R2 EDGE: PAT, static NAT web=203.0.113.3, NETGUARD-BLOCK ACL in Gi0/1", 230, 215),
    ("R1 CORE: router-on-a-stick, DHCP VLAN 10", 640, 150),
    ("VLAN 10 Office (DHCP)", 430, 385),
    ("VLAN 20 DMZ 172.16.0.64/28", 625, 385),
    ("VLAN 30 Mon .80/29", 880, 385),
]

# ---------------------------------------------------------------- running-configs
# The same settings as configs/*.txt, written the way IOS shows them in "show running-config".
ROUTER_HEAD = """!
version 15.1
no service timestamps log datetime msec
no service timestamps debug datetime msec
no service password-encryption
!
hostname {host}
!
{pre}ip cef
no ipv6 cef
!
license udi pid CISCO2911/K9 sn FTX1524{serial}
!
no ip domain-lookup
!
spanning-tree mode pvst
!
"""
ROUTER_TAIL = """interface GigabitEthernet0/2
 no ip address
 duplex auto
 speed auto
 shutdown
!
interface Vlan1
 no ip address
 shutdown
!
{routing}ip flow-export version 9
!
{acl}line con 0
!
line aux 0
!
line vty 0 4
 login
!
end
"""


def iface(name, desc, ip=None, extra=()):
    lines = [f"interface {name}", f" description {desc}"]
    lines.append(f" ip address {ip}" if ip else " no ip address")
    lines += [f" {e}" for e in extra]
    if "." not in name:
        lines += [" duplex auto", " speed auto"]
    return "\n".join(lines) + "\n!\n"


def router_config(host, serial, ifaces, routing="ip classless\n!\n", pre="", acl=""):
    return (ROUTER_HEAD.format(host=host, serial=serial, pre=pre) + "".join(ifaces)
            + ROUTER_TAIL.format(routing=routing, acl=acl))


CONFIGS = {
    "ISP": router_config("ISP", "1SP0", [
        iface("GigabitEthernet0/0", "WAN to R2 (campus edge)", "203.0.113.1 255.255.255.248"),
        iface("GigabitEthernet0/1", "Internet LAN (attacker + public server)", "198.51.100.1 255.255.255.0"),
    ]),
    "R2": router_config("R2", "R2E0", [
        iface("GigabitEthernet0/0", "Link to R1 core (OSPF area 0)", "172.16.0.90 255.255.255.252", ["ip nat inside"]),
        iface("GigabitEthernet0/1", "WAN to ISP", "203.0.113.2 255.255.255.248", ["ip nat outside"]),
    ], routing="""router ospf 1
 router-id 2.2.2.2
 log-adjacency-changes
 network 172.16.0.88 0.0.0.3 area 0
 default-information originate
!
ip nat inside source list 1 interface GigabitEthernet0/1 overload
ip nat inside source static 172.16.0.66 203.0.113.3
ip classless
ip route 0.0.0.0 0.0.0.0 203.0.113.1
!
""", acl="""access-list 1 remark Office LAN VLAN 10 may use PAT
access-list 1 permit 172.16.0.0 0.0.0.63
!
"""),
    "R1": router_config("R1", "R1C0", [
        iface("GigabitEthernet0/0", "Link to R2 edge (OSPF area 0)", "172.16.0.89 255.255.255.252"),
        iface("GigabitEthernet0/1", "802.1Q trunk to SWCore"),
        iface("GigabitEthernet0/1.10", "VLAN 10 Office LAN 172.16.0.0/26", "172.16.0.1 255.255.255.192", ["encapsulation dot1Q 10"]),
        iface("GigabitEthernet0/1.20", "VLAN 20 Server zone DMZ 172.16.0.64/28", "172.16.0.65 255.255.255.240", ["encapsulation dot1Q 20"]),
        iface("GigabitEthernet0/1.30", "VLAN 30 Monitoring 172.16.0.80/29", "172.16.0.81 255.255.255.248", ["encapsulation dot1Q 30"]),
    ], pre="""ip dhcp excluded-address 172.16.0.1 172.16.0.9
!
ip dhcp pool OFFICE
 network 172.16.0.0 255.255.255.192
 default-router 172.16.0.1
 dns-server 172.16.0.68
!
""", routing="""router ospf 1
 router-id 1.1.1.1
 log-adjacency-changes
 passive-interface GigabitEthernet0/1.10
 passive-interface GigabitEthernet0/1.20
 passive-interface GigabitEthernet0/1.30
 network 172.16.0.0 0.0.0.63 area 0
 network 172.16.0.64 0.0.0.15 area 0
 network 172.16.0.80 0.0.0.7 area 0
 network 172.16.0.88 0.0.0.3 area 0
!
ip classless
!
"""),
}


def switch_config(host, ports):
    out = ["!", "version 12.2", "no service timestamps log datetime msec", "no service timestamps debug datetime msec",
           "no service password-encryption", "!", f"hostname {host}", "!", "no ip domain-lookup", "!",
           "spanning-tree mode pvst", "spanning-tree extend system-id", "!"]
    names = [f"FastEthernet0/{i}" for i in range(1, 25)] + ["GigabitEthernet0/1", "GigabitEthernet0/2"]
    for n in names:
        out.append(f"interface {n}")
        out += [f" {line}" for line in ports.get(n, [])]
        out.append("!")
    out += ["interface Vlan1", " no ip address", " shutdown", "!", "line con 0", "!", "line vty 0 4", " login",
            "line vty 5 15", " login", "!", "end"]
    return "\n".join(out) + "\n"


SWCORE_PORTS = {}
for i in range(1, 11):
    SWCORE_PORTS[f"FastEthernet0/{i}"] = ["description Office PCs", "switchport access vlan 10", "switchport mode access",
                                         "switchport port-security", "switchport port-security mac-address sticky",
                                         "switchport port-security violation restrict", "spanning-tree portfast"]
for i in range(11, 16):
    SWCORE_PORTS[f"FastEthernet0/{i}"] = ["description DMZ servers (web .66, FTP .67, DNS .68)",
                                         "switchport access vlan 20", "switchport mode access", "spanning-tree portfast"]
for i in range(16, 21):
    SWCORE_PORTS[f"FastEthernet0/{i}"] = ["description Monitoring (NetGuard station .82)",
                                         "switchport access vlan 30", "switchport mode access", "spanning-tree portfast"]
SWCORE_PORTS["GigabitEthernet0/1"] = ["description 802.1Q trunk to R1", "switchport trunk allowed vlan 10,20,30",
                                      "switchport mode trunk"]
CONFIGS["SWCore"] = switch_config("SWCore", SWCORE_PORTS)
CONFIGS["SW-Internet"] = switch_config("SW-Internet", {})

# ---------------------------------------------------------------- helpers
rng = random.Random(20261128)
MAC_RE = re.compile(r"^[0-9A-F]{4}\.[0-9A-F]{4}\.[0-9A-F]{4}$")
used_macs: set[str] = set()


def new_mac():
    while True:
        v = rng.getrandbits(32)
        m = f"0060.{(v >> 16) & 0xFFFF:04X}.{v & 0xFFFF:04X}"   # 00:60:xx (a Cisco-style prefix PT uses)
        if m not in used_macs:
            used_macs.add(m)
            return m


def link_local(mac):
    h = mac.replace(".", "")
    b = bytes.fromhex(h)
    eui = bytes([b[0] ^ 0x02]) + b[1:3] + b"\xff\xfe" + b[3:]
    groups = [f"{(eui[i] << 8) | eui[i + 1]:X}" for i in range(0, 8, 2)]
    return "FE80::" + ":".join(groups)


def set_text(elem, tag, value):
    e = elem.find(tag)
    if e is None:
        e = ET.SubElement(elem, tag)
    e.text = value
    return e


def set_lines(elem, lines):
    for c in list(elem):
        elem.remove(c)
    for line in lines:
        ET.SubElement(elem, "LINE").text = line


def load(pt_root, rel):
    return ET.fromstring(pt_decrypt((pt_root / rel).read_bytes()))


def template(root, model):
    for d in root.find("NETWORK/DEVICES"):
        if d.find("ENGINE/TYPE").attrib.get("model") == model:
            return d
    raise SystemExit(f"template {model} not found")


# ---------------------------------------------------------------- build
def build(pt_root: Path) -> bytes:
    base = load(pt_root, BASE)
    server_src = load(pt_root, SERVER_SRC)
    templates = {m: copy.deepcopy(template(base, m)) for m in ("2911", "2960-24TT", "PC-PT")}
    templates["Server-PT"] = copy.deepcopy(template(server_src, "Server-PT"))

    # a physical "place" (the office) where every device node will live
    pc_ws = templates["PC-PT"].find("WORKSPACE")
    office_path = pc_ws.find("PHYSICAL").text.split(",")[:-1]
    pw = base.find("PHYSICALWORKSPACE")
    parent_of = {c: p for p in pw.iter() for c in p}
    office_children = None
    for n in pw.iter("NODE"):
        u = n.find("UUID_STR")
        if u is not None and u.text == office_path[-1]:
            office_children = n.find("CHILDREN")
    node_template = None
    old_dev_uuids = set()
    for d in base.find("NETWORK/DEVICES"):
        old_dev_uuids.add(d.find("WORKSPACE/PHYSICAL").text.split(",")[-1])
    for n in list(pw.iter("NODE")):
        u = n.find("UUID_STR")
        if u is not None and u.text in old_dev_uuids:
            if node_template is None and n.find("TYPE").text == "6":
                node_template = copy.deepcopy(n)
            parent_of[n].remove(n)

    devices_el = base.find("NETWORK/DEVICES")
    links_el = base.find("NETWORK/LINKS")
    for c in list(devices_el):
        devices_el.remove(c)
    for c in list(links_el):
        links_el.remove(c)
    for sec in ("COMMAND_LOGS",):
        e = base.find(sec)
        if e is not None:
            for c in list(e):
                e.remove(c)

    refs, addrs = {}, {}
    for i, (name, model, x, y) in enumerate(DEVICES):
        d = copy.deepcopy(templates[model])
        eng = d.find("ENGINE")
        set_text(eng, "NAME", name)
        ref = f"save-ref-id:{rng.getrandbits(63)}"
        refs[name] = ref
        set_text(eng, "SAVE_REF_ID", ref)
        set_text(eng, "SERIALNUMBER", f"PTT0926{rng.getrandbits(24):06X}")
        # unique MAC addresses (and the IPv6 link-local addresses derived from them)
        for port in eng.iter("PORT"):
            mac_el = port.find("MACADDRESS")
            if mac_el is None or not MAC_RE.match(mac_el.text or ""):
                continue
            mac = new_mac()
            mac_el.text = mac
            set_text(port, "BIA", mac)
            for tag in ("IPV6_LINK_LOCAL", "IPV6_DEFAULT_LINK_LOCAL"):
                if port.find(tag) is not None:
                    port.find(tag).text = link_local(mac)
            addrs6 = port.find("IPV6_ADDRESSES")
            if addrs6 is not None:
                for a in list(addrs6):
                    addrs6.remove(a)
        for e in eng.iter():
            if e.tag not in ("MACADDRESS", "BIA") and e.text and MAC_RE.match(e.text.strip()):
                e.text = new_mac()
        # logical position, unique runtime ids
        ws = d.find("WORKSPACE")
        logical = ws.find("LOGICAL")
        set_text(logical, "X", str(x))
        set_text(logical, "Y", str(y))
        addrs[name] = 500000000 + i * 1000
        set_text(logical, "MEM_ADDR", str(addrs[name] + 1))
        set_text(logical, "DEV_ADDR", str(addrs[name]))
        # physical workspace: one node per device in the office
        node_uuid = "{" + str(uuid.UUID(int=rng.getrandbits(128), version=4)) + "}"
        ws.find("PHYSICAL").text = ",".join(office_path + [node_uuid])
        cpur = ws.find("PHYSICAL_CPUR")
        if cpur is not None:
            set_text(cpur, "PARENT_PATH", ",".join(office_path))
            set_text(cpur, "X", str(40 + (i % 7) * 70))
            set_text(cpur, "Y", str(120 + (i // 7) * 120))
        node = copy.deepcopy(node_template)
        node.find("NAME").text = name
        node.find("UUID_STR").text = node_uuid
        node.find("X").text = str(40 + (i % 7) * 70)
        node.find("Y").text = str(120 + (i // 7) * 120)
        office_children.append(node)

        if model in ("2911", "2960-24TT"):
            lines = CONFIGS[name].rstrip("\n").split("\n")
            set_lines(eng.find("RUNNINGCONFIG"), lines)
            set_lines(eng.find("STARTUPCONFIG"), lines)   # as after "write memory"
            set_text(eng, "SYS_NAME", name)
            if name == "SWCore":
                vlans = eng.find("VLANS")
                for num, vname in VLANS:
                    ET.SubElement(vlans, "VLAN", {"number": str(num), "rspan": "0", "name": vname})
                vlans[:] = sorted(vlans, key=lambda v: int(v.attrib["number"]))
        else:
            port = next(p for p in eng.iter("PORT") if p.find("TYPE").text == "eCopperFastEthernet")
            h = HOSTS[name]
            if h is None:
                set_text(port, "PORT_DHCP_ENABLE", "true")
                for t in ("IP", "SUBNET", "PORT_GATEWAY", "PORT_DNS"):
                    set_text(port, t, None)
            else:
                ip, mask, gw, dns = h
                set_text(port, "IP", ip)
                set_text(port, "SUBNET", mask)
                set_text(port, "PORT_GATEWAY", gw)
                set_text(port, "PORT_DNS", dns or None)
                set_text(port, "PORT_DHCP_ENABLE", "false")
                set_text(eng, "GATEWAY", gw)
                set_text(eng.find("DNS_CLIENT"), "SERVER_IP", dns or None)
            if model == "Server-PT":
                dns_srv = eng.find("DNS_SERVER")
                db = dns_srv.find("NAMESERVER-DATABASE")
                for c in list(db):
                    db.remove(c)
                if name == "DNS":
                    dns_srv.find("ENABLED").text = "1"
                    for host, ip in DNS_RECORDS:
                        rr = ET.SubElement(db, "RESOURCE-RECORD")
                        for tag, val in (("TYPE", "A-REC"), ("NAME", host), ("TTL", "86400"), ("IPADDRESS", ip)):
                            ET.SubElement(rr, tag).text = val
                else:
                    dns_srv.find("ENABLED").text = "0"
                if name == "FTP":
                    accounts = eng.find("FTP_SERVER/USER_ACCOUNT_MNGR")
                    acc = ET.SubElement(accounts, "ACCOUNT")
                    for tag, val in zip(("USERNAME", "PASSWORD", "PERMISSIONS"), FTP_USER, strict=True):
                        ET.SubElement(acc, tag).text = val
        devices_el.append(d)

    # replace the template's text notes with labels for the NetGuard zones
    for notes in base.iter("NOTES"):
        old = list(notes)
        sample = copy.deepcopy(old[0]) if old else None
        for n in old:
            notes.remove(n)
        if sample is None:
            continue
        for j, (text, x, y) in enumerate(NOTES):
            n = copy.deepcopy(sample)
            n.set("uuid", "{" + str(uuid.UUID(int=rng.getrandbits(128), version=4)) + "}")
            set_text(n, "X", str(x))
            set_text(n, "Y", str(y))
            set_text(n, "TEXT", text)
            set_text(n, "MEM_ADDR", str(700000000 + j))
            notes.append(n)

    for k, (a, pa, b, pb, kind) in enumerate(LINKS):
        link = ET.SubElement(links_el, "LINK")
        ET.SubElement(link, "TYPE").text = "eCopper"
        cable = ET.SubElement(link, "CABLE")
        for tag, val in (("LENGTH", "1"), ("FUNCTIONAL", "true"), ("FROM", refs[a]), ("PORT", pa),
                         ("TO", refs[b]), ("PORT", pb), ("FROM_DEVICE_MEM_ADDR", str(addrs[a])),
                         ("TO_DEVICE_MEM_ADDR", str(addrs[b])), ("FROM_PORT_MEM_ADDR", str(600000000 + 2 * k)),
                         ("TO_PORT_MEM_ADDR", str(600000001 + 2 * k)), ("GEO_VIEW_COLOR", "#000000"), ("TYPE", kind)):
            ET.SubElement(cable, tag).text = val

    return ET.tostring(base, encoding="utf-8", xml_declaration=False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pt-root", required=True, type=Path, help="folder with Packet Tracer's saves/ directory")
    ap.add_argument("--out", type=Path, default=HERE / "netguard.pkt")
    ap.add_argument("--copy", type=Path, action="append", default=[], help="also copy the result here")
    ap.add_argument("--xml", type=Path, help="also write the plain XML (for inspection)")
    args = ap.parse_args()
    xml = build(args.pt_root)
    if args.xml:
        args.xml.write_bytes(xml)
    data = pt_encrypt(xml)
    assert pt_decrypt(data) == xml, "round trip failed"
    args.out.write_bytes(data)
    print(f"wrote {args.out} ({len(data)} bytes, {len(DEVICES)} devices, {len(LINKS)} cables)")
    for c in args.copy:
        shutil.copyfile(args.out, c)
        print(f"copied to {c}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
