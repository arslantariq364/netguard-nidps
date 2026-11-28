"""Builds docs/NetGuard_Capture_Decoding_Detection_Guide.pdf from the repository's own source.

Every code listing and line number is read from the files at build time, so the guide always
matches the code it describes. Rebuild it after changing capture, decoding or detection code:

    pip install reportlab          # only needed for this tool (uses the DejaVu fonts of Linux)
    python tools/make_guide.py . docs/NetGuard_Capture_Decoding_Detection_Guide.pdf
"""

import ast
import sys
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    CondPageBreak,
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

REPO = Path(sys.argv[1])
OUT = Path(sys.argv[2])
sys.path.insert(0, str(REPO))
from netguard.config import load_config  # noqa: E402
from netguard.detect.rules.dns_tunnel import shannon_entropy  # noqa: E402

CFG = load_config(REPO / "config.yaml")

# ---------------------------------------------------------------- fonts and styles
FD = "/usr/share/fonts/truetype/dejavu/"
pdfmetrics.registerFont(TTFont("Sans", FD + "DejaVuSans.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Bold", FD + "DejaVuSans-Bold.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Italic", FD + "DejaVuSans-Oblique.ttf"))
pdfmetrics.registerFont(TTFont("Mono", FD + "DejaVuSansMono.ttf"))
pdfmetrics.registerFont(TTFont("Mono-Bold", FD + "DejaVuSansMono-Bold.ttf"))
pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans-Italic", boldItalic="Sans-Bold")
pdfmetrics.registerFontFamily("Mono", normal="Mono", bold="Mono-Bold", italic="Mono", boldItalic="Mono-Bold")

INK = colors.HexColor("#1f2933")
MUTED = colors.HexColor("#52606d")
ACCENT = colors.HexColor("#0b6e79")
RULE = colors.HexColor("#d9e2ec")
CODEBG = colors.HexColor("#f5f7fa")
HEADBG = colors.HexColor("#e6f0f1")

body = ParagraphStyle("body", fontName="Sans", fontSize=9.6, leading=14, textColor=INK, spaceAfter=5)
small = ParagraphStyle("small", parent=body, fontSize=8.4, leading=11.5, spaceAfter=0)
cell = ParagraphStyle("cell", parent=body, fontSize=8.4, leading=11.2, spaceAfter=0)
cellb = ParagraphStyle("cellb", parent=cell, fontName="Sans-Bold")
bullet = ParagraphStyle("bullet", parent=body, leftIndent=12, bulletIndent=2, spaceAfter=2.5)
h1 = ParagraphStyle("h1", fontName="Sans-Bold", fontSize=17, leading=22, textColor=ACCENT, spaceBefore=4, spaceAfter=10)
h2 = ParagraphStyle("h2", fontName="Sans-Bold", fontSize=12.5, leading=17, textColor=INK, spaceBefore=12, spaceAfter=5)
h3 = ParagraphStyle("h3", fontName="Sans-Bold", fontSize=10.4, leading=14, textColor=ACCENT, spaceBefore=9, spaceAfter=3)
where = ParagraphStyle("where", parent=small, textColor=MUTED, fontName="Sans-Italic", spaceAfter=3)
code = ParagraphStyle("code", fontName="Mono", fontSize=7.1, leading=9.0, textColor=INK, backColor=CODEBG,
                      borderPadding=(5, 5, 5, 5), leftIndent=5, rightIndent=5, spaceBefore=4, spaceAfter=9)
qstyle = ParagraphStyle("q", parent=body, fontName="Sans-Bold", spaceBefore=6, spaceAfter=1.5)
astyle = ParagraphStyle("a", parent=body, leftIndent=10)
toc1 = ParagraphStyle("toc1", fontName="Sans-Bold", fontSize=10, leading=15, leftIndent=0)
toc2 = ParagraphStyle("toc2", fontName="Sans", fontSize=9, leading=12.5, leftIndent=14, textColor=MUTED)

story: list = []


def c(text) -> str:
    """Inline code."""
    return f'<font face="Mono" size="8.6" color="#0b4f57">{escape(str(text))}</font>'


def P(text, style=body):
    story.append(Paragraph(text, style))


def B(*items):
    for it in items:
        story.append(Paragraph(it, bullet, bulletText="•"))


class Heading(Paragraph):
    def __init__(self, text, style, level):
        super().__init__(text, style)
        self.toc_level = level
        self.plain = text


def H1(text):
    story.append(PageBreak())
    story.append(Heading(text, h1, 0))


def H2(text):
    story.append(CondPageBreak(95 * mm))
    story.append(Heading(text, h2, 1))


def H3(text):
    story.append(CondPageBreak(35 * mm))
    story.append(Paragraph(text, h3))


def table(rows, widths, header=True):
    data = [[Paragraph(x if isinstance(x, str) else str(x), cellb if (header and i == 0) else cell)
             for x in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
    st = [("GRID", (0, 0), (-1, -1), 0.4, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
          ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        st.append(("BACKGROUND", (0, 0), (-1, 0), HEADBG))
    t.setStyle(TableStyle(st))
    story.append(t)
    story.append(Spacer(1, 7))


def pre(text):
    story.append(Preformatted(text, code, maxLineLength=118, newLineChars="  "))


# ---------------------------------------------------------------- source lookup
SRC: dict[str, list[str]] = {}
NODES: dict[str, dict[str, ast.AST]] = {}


def _load(rel):
    if rel not in SRC:
        text = (REPO / rel).read_text()
        SRC[rel] = text.splitlines()
        found = {}
        tree = ast.parse(text) if rel.endswith(".py") else ast.Module(body=[], type_ignores=[])
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                found[node.name] = node
                if isinstance(node, ast.ClassDef):
                    for sub in node.body:
                        if isinstance(sub, ast.FunctionDef):
                            found[f"{node.name}.{sub.name}"] = sub
        NODES[rel] = found


def span(rel, name):
    _load(rel)
    n = NODES[rel][name]
    start = n.decorator_list[0].lineno if getattr(n, "decorator_list", None) else n.lineno
    return start, n.end_lineno


def loc(rel, name):
    a, b = span(rel, name)
    return f"{rel}, lines {a}–{b}"


def lines(rel):
    _load(rel)
    return len(SRC[rel])


def listing(rel, name, title=None):
    """Show a function's real source with line numbers, under a 'where' caption."""
    a, b = span(rel, name)
    src = SRC[rel][a - 1:b]
    width = len(str(b))
    text = "\n".join(f"{i:>{width}}  {s}" for i, s in zip(range(a, b + 1), src, strict=True))
    cap = Paragraph(f"{escape(title or name)}  —  {c(rel)}  lines {a}–{b}", where)
    story.append(KeepTogether([cap, Preformatted(text, code, maxLineLength=118, newLineChars="  ")])
                 if b - a < 45 else cap)
    if b - a >= 45:
        story.append(Preformatted(text, code, maxLineLength=118, newLineChars="  "))


def snippet(rel, start_text, n_lines, title):
    _load(rel)
    src = SRC[rel]
    i = next(k for k, s in enumerate(src) if start_text in s)
    text = "\n".join(f"{k + 1:>3}  {src[k]}" for k in range(i, min(i + n_lines, len(src))))
    story.append(Paragraph(f"{escape(title)}  —  {c(rel)}  lines {i + 1}–{i + n_lines}", where))
    pre(text)


def p(rule, key):
    return CFG.rule(rule).get(key)


SNIF = "netguard/capture/sniffer.py"
DEC = "netguard/capture/decoder.py"
MOD = "netguard/models.py"
ENG = "netguard/detect/engine.py"
WIN = "netguard/detect/window.py"
BASE = "netguard/detect/rules/base.py"
RT = "netguard/runtime.py"
MAIN = "netguard/__main__.py"
R = "netguard/detect/rules/"

# ================================================================== title page
story.append(Spacer(1, 50 * mm))
story.append(Paragraph("NetGuard", ParagraphStyle("t0", fontName="Sans-Bold", fontSize=34, leading=40,
                                                  textColor=ACCENT, alignment=TA_CENTER)))
story.append(Spacer(1, 6))
story.append(Paragraph("Packet Capture, Decoding and Detection Rules", ParagraphStyle(
    "t1", fontName="Sans-Bold", fontSize=17, leading=22, textColor=INK, alignment=TA_CENTER)))
story.append(Spacer(1, 4))
story.append(Paragraph("How every function works, where it is in the code, and why it is built that way",
                       ParagraphStyle("t2", fontName="Sans", fontSize=11, leading=15, textColor=MUTED,
                                      alignment=TA_CENTER)))
story.append(Spacer(1, 30 * mm))
story.append(Paragraph(
    "CS2006 Computer Networks Lab · Group 7 · Network Intrusion Detection &amp; Prevention System<br/>"
    "Line numbers and code listings in this guide are read from the source files when the PDF is built, "
    "so they match the repository exactly.",
    ParagraphStyle("t3", parent=small, alignment=TA_CENTER, textColor=MUTED)))

story.append(PageBreak())
story.append(Paragraph("Contents", h1))
toc = TableOfContents()
toc.levelStyles = [toc1, toc2]
story.append(toc)

# ================================================================== 1. big picture
H1("1. The big picture")
P("NetGuard watches network packets, recognises attacks with simple, commented rules, gives every "
  "attacker a risk score, and blocks dangerous hosts. This guide covers the first three stages of that "
  "pipeline: <b>capture</b>, <b>decoding</b> and <b>detection</b>. Everything after the alert (risk "
  "score, firewall, database, dashboard) only consumes what these stages produce.")
pre("""  network card ──► 1. CAPTURE ──► 2. DECODE ──► 3. DETECT ──────────────► Alert ──► risk score ──► block / dashboard
  (promiscuous)     sniffer.py      decoder.py     engine.py + rules/*.py
                    Scapy packet    PacketSummary  9 rules, sliding windows,
                    + queue         (plain fields) cooldown""")
H2("1.1 Files and what each one does")
table([
    ["File", "Lines", "Job"],
    [c(SNIF), lines(SNIF), "Opens the network card(s), receives every packet, hands it to a worker thread through a queue."],
    [c(DEC), lines(DEC), "Reads each header (Ethernet, ARP, IP, TCP, UDP, ICMP, DNS) into a PacketSummary."],
    [c(MOD), lines(MOD), "The shared data shapes: PacketSummary (one packet), Alert (one detection), Severity."],
    [c(ENG), lines(ENG), "Runs every enabled rule on every packet; applies the alert cooldown."],
    [c(WIN), lines(WIN), "Sliding-window counters: “how many / how many different in the last N seconds”."],
    [c(BASE), lines(BASE), "Base class of all rules and the alert() helper."],
    [c(R + "*.py"), "", "One file per attack family: portscan, synflood, icmp, arp_spoof, bruteforce, web_attack, dns_tunnel."],
    [c(RT), lines(RT), "Glue: handle_raw() calls decode, handle_packet() calls the engine and the responder."],
    [c(MAIN), lines(MAIN), "Command line: chooses interfaces, starts capture (run) or reads a pcap (replay)."],
    [c("config.yaml"), lines("config.yaml"), "Every threshold of every rule. Changing a number here changes detection; no code change."],
], [55, 12, 103])

H2("1.2 One packet, start to finish")
P("Follow a single TCP SYN from an attacker at 198.51.100.50 to the web server 172.16.0.66 port 80:")
B(f"The kernel gives the frame to Scapy. Scapy calls {c('Sniffer._enqueue()')}, which only counts it and puts it on a queue ({loc(SNIF, 'Sniffer._enqueue')}).",
  f"The detector thread in {c('Sniffer._work()')} takes it off the queue and calls {c('NetGuard.handle_raw()')} ({loc(RT, 'NetGuard.handle_raw')}).",
  f"{c('decode()')} reads Ethernet → IP → TCP and returns a PacketSummary: proto=\"TCP\", src_ip=198.51.100.50, dst_ip=172.16.0.66, dport=80, tcp_flags=\"S\" ({loc(DEC, 'decode')}).",
  f"{c('handle_packet()')} drops duplicate copies seen on a second interface (ingress check), adds the packet to the traffic counters, and calls {c('DetectionEngine.process()')} ({loc(RT, 'NetGuard.handle_packet')}).",
  "The engine gives the packet to all 9 rules. The port-scan rule adds port 80 to the set of ports this source touched on this host; the SYN-flood rule adds one SYN to its per-second count. Neither is over its limit yet, so no alert.",
  "When the 16th different port arrives within 5 seconds, PortScanRule returns an Alert. The engine checks the cooldown and passes it on; the responder adds 40 risk points; at 70 points the attacker is blocked.")

H2("1.3 The three threads you should know")
table([
    ["Thread", "Code", "What it does"],
    ["Scapy capture", c("AsyncSniffer") + " started in " + c("Sniffer.start()"), "Receives packets from the kernel. Runs only " + c("_enqueue()") + ": count + put on queue. Never slow."],
    ["detector", c("Sniffer._work()"), "Takes packets off the queue: decode → detect → respond. All the slow work."],
    ["ticker", c("NetGuard._tick_loop()"), "Once per second: traffic totals, auto-unblock timer, capture-health check, dashboard update."],
], [30, 60, 80])
P("Why split capture and analysis? During a flood thousands of packets arrive per second. If Scapy had to "
  "wait for the rules on every packet, the kernel buffer would overflow and packets would be lost. With "
  "the queue, capture always keeps up; if the queue (200,000 packets) ever fills, the packet is counted "
  f"as {c('dropped')} instead of blocking capture.")

# ================================================================== 2. data shapes
H1("2. The data the stages pass to each other")
P(f"All modules agree on two small dataclasses in {c(MOD)}. Rules never touch Scapy objects, only these. "
  "This is why every rule can be unit-tested with hand-made packets and why the same rules work on live "
  "capture and on a recorded pcap.")
H2("2.1 PacketSummary: one decoded packet")
listing(MOD, "PacketSummary", "class PacketSummary (fields, flags, describe)")
table([
    ["Field", "Filled by", "Meaning / example"],
    [c("ts"), c("decode"), "Capture time from the packet (pkt.time), never the clock. Replaying a pcap gives the same alerts every time."],
    [c("length"), c("decode"), "Frame size in bytes (dashboard traffic chart)."],
    [c("proto"), "each reader", "“ARP”, “TCP”, “UDP”, “ICMP”, “IP” (IPv4 with another protocol), “OTHER”."],
    [c("iface"), c("decode"), "Interface it was captured on (used by the ingress check)."],
    [c("src_mac / dst_mac"), c("read_ethernet"), "Lower-case MAC addresses."],
    [c("src_ip / dst_ip"), c("read_ip / read_arp"), "IPv4 addresses (for ARP: the claimed sender IP and the asked-for IP)."],
    [c("ttl"), c("read_ip"), "IP time-to-live."],
    [c("sport / dport"), c("read_tcp / read_udp"), "Ports."],
    [c("tcp_flags"), c("read_tcp"), "Scapy flag letters exactly as on the wire, e.g. “S”, “SA”, “PA”, “FPU”, “” (no flags), “SEC”."],
    [c("flags") + " (property)", "computed", "tcp_flags without E and C (the ECN bits). Rules compare this. “SEC” → “S”."],
    [c("icmp_type"), "decode", "8 = echo request (ping), 0 = echo reply, 3 = unreachable, 13 = timestamp request."],
    [c("arp_op, arp_psrc, arp_hwsrc, arp_pdst"), c("read_arp"), "op 1 = who-has (request), 2 = is-at (reply); “IP arp_psrc is at MAC arp_hwsrc”."],
    [c("dns_qname"), c("read_udp"), "Name asked in a DNS question, trailing dot removed."],
    [c("payload"), c("app_data"), "First 1024 bytes of TCP/UDP application data (HTTP text, FTP replies)."],
], [42, 30, 98])
H3("TCP flag letters")
table([
    ["Letter", "Flag", "Meaning", "Seen in"],
    ["F", "FIN", "I have finished sending", "FIN scan, XMAS scan (FPU)"],
    ["S", "SYN", "Start a connection (step 1 of the handshake)", "port scan, SYN flood, SSH brute force"],
    ["R", "RST", "Abort the connection", "closed port reply"],
    ["P", "PSH", "Deliver data now", "data packets (PA)"],
    ["A", "ACK", "Acknowledges received data", "handshake step 3 (bare A), SYN-ACK (SA)"],
    ["U", "URG", "Urgent pointer valid", "XMAS scan"],
    ["E", "ECE", "ECN echo (congestion signal)", "ignored by rules"],
    ["C", "CWR", "Congestion window reduced", "ignored by rules"],
], [14, 14, 75, 67])
H2("2.2 Alert: one detection")
listing(MOD, "Alert", "class Alert")
P(f"{c('block_key')} says what to block: {c('ip:198.51.100.50')} or {c('mac:02:42:ac:10:00:14')} (ARP spoofing). "
  f"{c('None')} means “alert only” (used when the source may be spoofed). Severity points: LOW 10, MEDIUM 25, "
  f"HIGH 40, CRITICAL 70. A host is blocked at {CFG.block_threshold} points; scores fall by {CFG.decay_per_minute:g} points per minute.")

# ================================================================== 3. capture
H1("3. Packet capture")
P(f"File: {c(SNIF)}, plus interface choice in {c(MAIN)} and the per-packet entry point in {c(RT)}.")
H2("3.1 Choosing which network card to watch")
listing(MAIN, "choose_interfaces")
B("<b>-i NAME</b> given: exactly those interfaces; an unknown name stops with the list of available ones.",
  "<b>Docker lab up</b>: the three lab bridges from config.yaml (ng-inet 198.51.100.0/24, ng-dmz 172.16.0.64/28, ng-office 172.16.0.0/26).",
  "<b>Otherwise, local mode</b>: the computer's default interface, the one that holds the default route (e.g. wlp0s20f3).")
listing(SNIF, "default_interface")
P(f"In local mode {c('cmd_run()')} also: keeps the firewall in dry-run unless {c('--block')}, uses SQLite, "
  f"and pins your router: {c('router_binding()')} asks the router for its MAC with one ARP request and makes it a "
  f"static ARP binding, and both your own IP and the router's IP are whitelisted ({loc(MAIN, 'router_binding')}).")

H2("3.2 class Sniffer")
listing(SNIF, "Sniffer.__init__", "Sniffer.__init__")
B(f"{c('bpf')} = “ip or arp”: a Berkeley Packet Filter compiled into the kernel. IPv6 and other traffic is dropped before it ever reaches Python, which saves CPU.",
  f"{c('queue')}: a thread-safe {c('queue.Queue')} with room for {CFG.queue_size:,} packets.",
  f"{c('captured / dropped')}: counters shown on the dashboard (“capture drops”).")
listing(SNIF, "Sniffer._enqueue")
P("Runs in Scapy's capture thread for every packet. It must be tiny: increment a counter and "
  f"{c('put_nowait')}. If the queue is full it does not wait, it counts a drop. That is the whole defence "
  "against losing packets during a flood.")
listing(SNIF, "Sniffer._work")
P("The detector thread. It waits at most 0.2 s for a packet (so it notices stop requests), then calls "
  f"{c('on_packet')}, which is {c('NetGuard.handle_raw')}. The try/except means one strange packet can never "
  "stop the IDS; the error is logged and the loop continues.")
listing(SNIF, "Sniffer.start")
B(f"Starts the detector thread first, then Scapy's {c('AsyncSniffer')} with {c('prn=self._enqueue')} (callback per packet) and {c('store=False')} (do not keep packets in memory).",
  "Puts the card in promiscuous mode (Scapy's default), so the card passes up frames addressed to other hosts too. Needs root.",
  f"Waits 0.3 s and checks {c('alive')}. Scapy opens the interface inside its own thread, so a wrong name or missing permission only shows up there. If capture failed, {c('start()')} raises {c('CaptureError')} with Scapy's reason, and {c('cmd_run')} prints it and exits cleanly.")
listing(SNIF, "Sniffer.alive")
listing(SNIF, "Sniffer.error")
P(f"{c('alive')} is checked every second by the ticker ({c('NetGuard.tick')}). If the capture thread dies later "
  "(for example the Wi-Fi card disappears), NetGuard logs “packet capture stopped: reason” once and the "
  f"dashboard stats show {c('capture_alive: false')} with the error.")
listing(SNIF, "Sniffer.stop")

H2("3.3 From raw packet to the rules: handle_raw and handle_packet")
listing(RT, "NetGuard.handle_raw")
P(f"Decodes the packet. A packet that makes the decoder throw is counted in {c('decode_errors')} and skipped, so "
  f"a malformed packet cannot stop live capture or a pcap replay. {c('None')} (IPv6, non-IP) is ignored. "
  f"With {c('--show-packets')} every decoded packet is printed with {c('PacketSummary.describe()')}.")
listing(RT, "NetGuard._is_ingress")
P("In the lab the host routes between the bridges, so a packet from the attacker to the web server is "
  "captured twice: on ng-inet (where it enters) and on ng-dmz (where it leaves). Counting both would double "
  "every count. The packet is analysed only on the interface whose subnet contains its source IP. ARP "
  "never crosses a router, so it is always analysed. In local mode the interface has no configured subnet, "
  "so every packet counts.")
listing(RT, "NetGuard.handle_packet")

H2("3.4 Replay: the same pipeline without a network card")
P(f"{c('python -m netguard replay file.pcap')} reads a saved capture with Scapy's {c('PcapReader')} and calls the "
  f"same {c('handle_raw()')} for each packet ({loc(MAIN, 'cmd_replay')}). Because rules use the packet's own "
  "timestamp, a replay produces exactly the alerts the live run produced. This is how the tests and CI check "
  "every rule without root or Docker.")

# ================================================================== 4. decoding
H1("4. Decoding")
P(f"File: {c(DEC)}. One public function, {c('decode()')}, and one small helper per header. Each helper fills "
  "part of the PacketSummary.")
pre("""  Ethernet (L2) ─┬─ ARP (L2) ......................... read_arp      → ARP spoofing
                 └─ IPv4 (L3) ─┬─ TCP (L4) ─ data ...... read_tcp      → scan, SYN flood, brute force, web
                               ├─ UDP (L4) ─ DNS (L7) .. read_udp      → DNS tunnelling
                               └─ ICMP ................. icmp_type     → ICMP flood, ping sweep""")
listing(DEC, "decode")
B("Creates the PacketSummary with the time, length and interface.",
  "Ethernet header present? Read the MACs.",
  "ARP? Read it and stop; ARP has no IP layer.",
  "No IPv4 layer? Return None: not analysed (IPv6 and others).",
  "Read IP, then exactly one of TCP / UDP / ICMP.",
  f"Why {c('haslayer()')} is safe with ICMP errors: a “port unreachable” message quotes the old UDP/TCP header inside it. Scapy parses that copy as {c('UDPerror')}/{c('TCPerror')}, which are different classes, so {c('haslayer(UDP)')} is False and the packet stays “ICMP”. A test checks this.")
listing(DEC, "read_ethernet")
listing(DEC, "read_arp")
P(f"ARP's {c('psrc')}/{c('hwsrc')} are the sender's claim “IP X is at MAC Y”. That claim is exactly what an "
  "ARP spoofer lies about, so these are the fields the ARP rule checks. src_ip/dst_ip are also filled so the "
  "dashboard can show who talked to whom.")
listing(DEC, "read_ip")
listing(DEC, "read_tcp")
P(f"{c('str(tcp.flags)')} gives Scapy's letters in the fixed order F S R P A U E C, so FIN+PSH+URG is always "
  "“FPU” and a SYN-ACK is “SA”.")
listing(DEC, "read_udp")
P(f"Only DNS <i>questions</i> ({c('qr == 0')}) matter for tunnelling: the hidden data is in the name the "
  "client asks for. The name is decoded from bytes (bad bytes replaced, never a crash) and the final dot "
  "removed.")
listing(DEC, "app_data")
P("An Ethernet frame is at least 60 bytes. A tiny packet such as the FTP reply “530” is padded with zeros. "
  "Scapy stores those zeros in a Padding layer; without cutting it off, rules would see bytes the sender "
  "never sent. Only the first 1024 bytes are kept (config: capture.payload_bytes): enough for an HTTP "
  "request line, an FTP reply or a form body.")
listing(MOD, "PacketSummary.flags", "PacketSummary.flags")
P("ECN (Explicit Congestion Notification) uses two TCP flag bits, E and C, to signal congestion. Some "
  "systems send their SYN as “SEC”. Before this property, the rules compared tcp_flags with “S”, so a SYN "
  "scan with the ECN bits set raised no alert at all: a simple evasion. The decoder still records the "
  "exact flags (matching Wireshark); the rules compare the flags without E and C.")

# ================================================================== 5. detection framework
H1("5. Detection framework")
H2("5.1 Configuration of a rule")
P(f"Each rule has a section under {c('rules:')} in config.yaml. Three keys are common to all rules "
  f"({c('enabled')}, {c('severity')}, {c('cooldown_s')}); the rest are the rule's own thresholds, read with "
  f"{c('cfg.get(name, default)')}. Example:")
snippet("config.yaml", "  portscan:", 7, "config.yaml: port-scan section")

H2("5.2 The Rule base class and alert()")
listing(BASE, "Rule")
P(f"Every rule is a class with class attributes {c('rule_id')} (its config section), {c('attack')} (dashboard "
  f"name), {c('layer')} and one method {c('process(p)')} that returns a list of Alerts, usually empty. "
  f"{c('alert()')} builds the Alert: by default the packet's <b>sender</b> is the attacker and its IP is what "
  "gets blocked. A rule overrides fields only when that is wrong: the FTP rule (attacker is the receiver), "
  "the ARP rule (block the MAC), the distributed SYN flood (block nobody).")
snippet("netguard/detect/rules/__init__.py", "ALL_RULES", 11, "rules/__init__.py: the rule registry")

H2("5.3 DetectionEngine")
listing(ENG, "DetectionEngine.__init__")
P("Creates one object of each enabled rule. Each rule object keeps its own counters for the whole run. "
  "The ARP rule also receives the static IP→MAC bindings (lab gateways, or in local mode your own address "
  "and your router).")
listing(ENG, "DetectionEngine.process")
B("Every packet goes to every rule, in the registry order.",
  f"<b>Isolation</b>: if a rule throws, the error is logged with the rule name and packet, counted in {c('rule_errors')}, and the other rules still run.",
  f"Every alert goes through the cooldown filter. Memory guard: if more than {100_000:,} cooldown entries exist, they are all forgotten.")
listing(ENG, "DetectionEngine._cooling_down")
P("The cooldown key is (rule, attack name, attacker, severity). While an attack goes on, the same alert is "
  f"let through at most once per {c('cooldown_s')} (1 s). That is on purpose: each repeat adds risk points, "
  "so a HIGH attack (40 points) reaches 80 after about one second and is blocked, without sending thousands of "
  "identical alerts to the dashboard. Because severity is in the key, an escalation (HIGH → CRITICAL port "
  "scan) is never suppressed.")
listing(ENG, "DetectionEngine.forget")

H2("5.4 Sliding windows: the counting behind threshold rules")
P("Threshold detection means: “did this source do X more than N times in the last W seconds?”. "
  f"{c(WIN)} provides two counters. Times are packet timestamps, so replays are deterministic.")
listing(WIN, "SlidingCounter")
B(f"{c('_events')}: for each key (e.g. a source IP) a deque (double-ended queue) of event times, oldest on the left.",
  f"{c('add(key, ts)')}: append the new time, then pop from the left every time ≤ ts − window. What remains is exactly the events in the window (ts − window, ts]. Returns the count. Each event is appended and removed once, so the cost is constant per packet.",
  f"{c('count(key, now)')}: same clean-up without adding (used by the SYN-flood rule to read the ACK count).",
  f"{c('prune(now)')}: memory guard. When {50_000:,} keys exist, keys whose newest event left the window are deleted. A flood with random fake sources therefore cannot grow memory forever.")
listing(WIN, "DistinctCounter")
P(f"Counts how many <i>different</i> values one key touched in the window, e.g. how many different ports one "
  f"source probed on one host. Next to the deque of (time, value) it keeps a {c('Counter')} of how often each "
  "value is still in the window; when a value's count drops to zero it is removed, so "
  f"{c('len(counts)')} is the number of distinct values. Probing port 80 a hundred times counts as 1.")
H3("Worked example: DistinctCounter with a 5 s window")
table([
    ["Time", "Port", "Events in window", "Distinct ports", "Note"],
    ["0.0", "22", "(0.0,22)", "1", ""],
    ["0.1", "80", "(0.0,22) (0.1,80)", "2", ""],
    ["0.2", "80", "(0.0,22) (0.1,80) (0.2,80)", "2", "80 again: still 2"],
    ["5.05", "443", "(0.1,80) (0.2,80) (5.05,443)", "2", "0.0 ≤ 5.05−5 → port 22 left the window"],
], [14, 14, 70, 22, 50])

# ================================================================== 6. rules
H1("6. The detection rules, one by one")
P("Each rule below: the networking idea, the exact condition, the code, a worked example, how it avoids false "
  "alarms, and its limits. Thresholds are the current values in config.yaml.")
table([
    ["Rule (rule_id)", "Layer", "Fires when", "Severity", "Blocks"],
    ["Port scan (portscan)", "L4", f"> {p('portscan','distinct_ports')} different ports of one host in {p('portscan','window_s')} s; > {p('portscan','critical_ports')} = CRITICAL", "HIGH / CRITICAL", "sender IP"],
    ["SYN flood (synflood)", "L4", f"> {p('synflood','syn_per_window')} SYN/s to one service, < {p('synflood','max_ack_ratio'):.0%} handshakes completed; or > {p('synflood','distributed_syn_per_window')} SYN/s from any sources", "HIGH", "sender IP / nobody"],
    ["ICMP flood (icmp_flood)", "L3", f"> {p('icmp_flood','echo_per_window')} echo requests/s from one source", "HIGH", "sender IP"],
    ["Ping sweep (ping_sweep)", "L3", f"pings to > {p('ping_sweep','distinct_hosts')} hosts in {p('ping_sweep','window_s')} s", "MEDIUM", "sender IP"],
    ["ARP spoofing (arp_spoof)", "L2", "known IP claimed by a new MAC, or one MAC claiming a second IP", "HIGH", "attacker MAC"],
    ["FTP brute force (ftp_bruteforce)", "L7", f"> {p('ftp_bruteforce','failures')} “530” replies to one client in {p('ftp_bruteforce','window_s')} s", "HIGH", "receiver IP"],
    ["SSH brute force (ssh_bruteforce)", "L4", f"> {p('ssh_bruteforce','connections')} new connections to port 22 in {p('ssh_bruteforce','window_s')} s", "HIGH", "sender IP"],
    ["Web attack (web_attack)", "L7", "decoded HTTP text matches a SQLi / XSS / path-traversal signature", "HIGH", "sender IP"],
    ["DNS tunnelling (dns_tunnel)", "L7", f"name > {p('dns_tunnel','max_name_length')} chars, or a ≥{p('dns_tunnel','entropy_min_label')}-char label with entropy > {p('dns_tunnel','entropy_threshold')}", "MEDIUM", "sender IP"],
], [36, 13, 74, 22, 25])

# ---- port scan
H2("6.1 Port scan")
P("<b>Idea.</b> A normal client connects to one or two ports of a server. A scanner knocks on many ports to "
  "find open services. nmap -sS sends a bare SYN to each port and never finishes the handshake. Stealth scans "
  "use flag combinations no real client sends: FIN alone, no flags (NULL) or FIN+PSH+URG (XMAS).")
snippet(R + "portscan.py", "PROBE_TYPES", 1, "probe flag patterns")
listing(R + "portscan.py", "PortScanRule.process")
B("Only TCP packets whose flags (ECN ignored) are a probe pattern: S, F, empty, FPU.",
  "Key = (source IP, destination IP): ports of <i>one</i> host probed by <i>one</i> source.",
  f"Alert when distinct ports > {p('portscan','distinct_ports')}; severity CRITICAL above {p('portscan','critical_ports')}.",
  "<b>No false alarm from the victim:</b> the server's replies (SYN-ACK “SA”, RST-ACK “RA”) also touch many ports, but they are not probe patterns, so the victim never looks like a scanner.")
P("<b>Worked example.</b> nmap scans 1,000 ports in about 0.2 s. At the 16th port → HIGH alert, 40 points. "
  "At the 101st port the severity becomes CRITICAL; severity is part of the cooldown key, so this alert passes "
  "at once: 40 + 70 = 110, capped at 100 → blocked within a fraction of a second.")
P("<b>Limits.</b> A slow scan (fewer than 16 ports per 5 s) and a horizontal scan (one port on many hosts) "
  "are not detected by this rule.")

# ---- syn flood
H2("6.2 TCP SYN flood")
P("<b>Idea.</b> Every SYN makes the server reserve memory for a half-open connection and wait for the final "
  "ACK. A flood sends SYNs fast and never sends that ACK, so the backlog fills and real users are refused "
  "(RFC 4987).")
listing(R + "synflood.py", "SynFloodRule.process")
B("Key = (source, destination, destination port): one attacker against one service.",
  "Bare ACKs (flags “A”) are counted per key: they mean a handshake was completed.",
  f"Rule 1: > {p('synflood','syn_per_window')} SYNs in {p('synflood','window_s')} s <b>and</b> ACKs/SYNs < {p('synflood','max_ack_ratio')}. A busy honest client completes its handshakes, so its ratio is near 1 and it is not flagged.",
  f"Rule 2: > {p('synflood','distributed_syn_per_window')} SYNs/s to one server from any sources. With hping3 --rand-source the sources are fake, so blocking them would block innocent addresses: the alert has {c('block_key=None')}.",
  "A fast port scan sends one SYN to each of many ports, so per port it never reaches 100: it is reported by the port-scan rule, not as a flood.")
P("<b>Worked example.</b> hping3 at 1,000 SYN/s: after 101 SYNs (0.1 s) with 0 ACKs, the ratio is 0 % → HIGH "
  "alert, 40 points. One second later (cooldown) the next alert → 80 points → blocked.")

# ---- icmp
H2("6.3 ICMP flood and ping sweep")
P("<b>Idea.</b> ICMP echo request (type 8) is “are you there?”, echo reply (type 0) is “yes” (RFC 792). A normal "
  "ping is one per second. A <b>flood</b> hammers one host; a <b>sweep</b> pings every address to find live hosts.")
listing(R + "icmp.py", "IcmpFloodRule.process")
listing(R + "icmp.py", "PingSweepRule.process")
B(f"Flood: SlidingCounter per source; > {p('icmp_flood','echo_per_window')} requests in {p('icmp_flood','window_s')} s. Replies (type 0) are ignored, so the victim answering is never flagged.",
  f"Sweep: DistinctCounter of destination hosts per source; > {p('ping_sweep','distinct_hosts')} hosts in {p('ping_sweep','window_s')} s. Timestamp requests (type 13) count too, because nmap -sn sends them.",
  "Limit: on the same subnet, nmap -sn run as root uses ARP instead of ICMP, which this rule does not see.")

# ---- arp
H2("6.4 ARP spoofing")
P("<b>Idea.</b> Inside one LAN, hosts find each other's MAC with ARP (“who has 172.16.0.1?” / “172.16.0.1 is at "
  "aa:bb:…”, RFC 826). ARP has no authentication, so an attacker can keep saying “the gateway is at <i>my</i> "
  "MAC”, and the victim then sends its traffic to the attacker (man in the middle).")
listing(R + "arp_spoof.py", "ArpSpoofRule.__init__")
listing(R + "arp_spoof.py", "ArpSpoofRule.process")
P("Step by step:")
B("Ignore anything that is not ARP, or has no claimed IP/MAC, or claims 0.0.0.0 (an ARP probe, RFC 5227).",
  f"<b>IP never seen before.</b> Look for another IP owned by the same MAC that was active within {p('arp_spoof','multi_ip_window_s')} s and is not static. None → learn the new binding, no alert. Found → alert “MAC (owner of X) now also claims to be Y” (rule 2: a normal PC has one address).",
  "<b>Same MAC as remembered.</b> Normal; refresh last_seen.",
  f"<b>Different MAC.</b> If the binding is learned (not static) and the old owner has been silent more than {p('arp_spoof','relearn_after_s')} s, accept the change (a restarted machine or a new DHCP lease); otherwise alert (rule 1).",
  "The attacker is blocked by <b>MAC</b>, not IP: the IP in the packet belongs to the victim. There is no Cisco ACL for it (ACLs work at L3); the switch defence is port-security / Dynamic ARP Inspection.")
P("<b>Static bindings</b> never change: those in config.yaml, the host's own address on every sniffed interface "
  "(the gateway in the lab) and, in local mode, your router's MAC asked at start-up. So spoofing the gateway "
  "is detected from the very first fake packet, even if NetGuard started after the attack.")
P("<b>Limits.</b> If a learned (non-static) IP is spoofed before NetGuard has ever seen the real owner, the first "
  "claim is learned as true. Proxy-ARP routers and hosts with several IPs on one card can trigger rule 2.")

# ---- brute force
H2("6.5 FTP and SSH brute force")
listing(R + "bruteforce.py", "FtpBruteForceRule.process")
P("FTP is plain text: after a wrong password the server answers “530 Login incorrect.” (RFC 959). The rule "
  "counts packets <i>from</i> port 21 that start with “530”. That reply goes from the server to the attacker, so "
  f"the attacker is the <b>destination</b>: the alert swaps the roles and blocks the receiver. "
  f"> {p('ftp_bruteforce','failures')} failures in {p('ftp_bruteforce','window_s')} s.")
listing(R + "bruteforce.py", "SshBruteForceRule.process")
P(f"SSH is encrypted, so failures cannot be read. But OpenSSH allows only about 6 password tries per connection, "
  f"so a guessing tool must keep opening new connections. The rule counts new connections (SYN to port 22) per "
  f"source: > {p('ssh_bruteforce','connections')} in {p('ssh_bruteforce','window_s')} s. Measured with hydra -t 4: about 5 connections per "
  "25 s, hence the 60 s window. Limit: a very slow guesser stays under the threshold.")

# ---- web
H2("6.6 Web attacks: SQL injection, XSS, path traversal")
snippet(R + "web_attack.py", "SIGNATURES:", 11, "the signatures (regular expressions)")
listing(R + "web_attack.py", "normalise")
listing(R + "web_attack.py", "match")
listing(R + "web_attack.py", "WebAttackRule.process")
B("Signature detection: look for known fingerprints of attacks in the request text (OWASP injection category).",
  f"{c('normalise()')} URL-decodes twice (catches double encoding such as %2527 → %27 → '), decodes HTML entities, and lower-cases. Attackers and browsers encode special characters, so matching the raw bytes would miss them.",
  "Only TCP to ports 80/8080, and only packets that start with an HTTP method or contain “=” (a form body), so random binary data is not scanned.",
  "Examples: “' OR 1=1” (always-true condition), “UNION SELECT”, “'; DROP TABLE”, “&lt;script&gt;”, “onerror=alert”, “../../etc/passwd”.",
  "Limits: HTTPS is encrypted and cannot be inspected; only the first 1024 bytes of a packet are checked; an attack split across TCP segments may be missed.")

# ---- dns
H2("6.7 DNS tunnelling")
P("<b>Idea.</b> DNS is almost never blocked, so malware hides data in the names it asks for, e.g. "
  "“aGVsbG8gd29ybGQ.data.evil.com”. Real names are short and made of words; tunnelled names are long and random.")
listing(R + "dns_tunnel.py", "shannon_entropy")
listing(R + "dns_tunnel.py", "DnsTunnelRule.process")
ex = [("google", None), ("mail-attachment", None), ("aGVsbG8gd29ybGQgc2VjcmV0ZGF0YQ", None), ("k3j9x2m8q7w1z5v4b6n0", None)]
ex = [(w, shannon_entropy(w.lower())) for w, _ in ex]
P("Shannon entropy H = −Σ p·log<sub>2</sub>(p), where p is how often each character appears. It is the average "
  "number of bits per character: low for repetitive words, high for random text. Examples computed by the "
  "real function:")
table([["Label", "Length", "Entropy (bits/char)", "Checked?"]] +
      [[c(w), len(w), f"{h:.2f}", "yes (≥ 20 chars)" if len(w) >= p('dns_tunnel', 'entropy_min_label') else "no (too short)"] for w, h in ex],
      [70, 18, 38, 44])
B(f"Alert if the whole name is longer than {p('dns_tunnel','max_name_length')} characters, or any label of at least {p('dns_tunnel','entropy_min_label')} characters has entropy above {p('dns_tunnel','entropy_threshold')}.",
  "Reverse lookups (*.in-addr.arpa, *.ip6.arpa) are skipped. An IPv6 reverse name is 32 hex digits and about 72 characters long, and every computer on an IPv6 network sends them; they carry no free text. Only names that <i>end</i> in a reverse zone are skipped, so “….ip6.arpa.evil.com” is still checked.",
  "Limits: a tunnel with short, word-like labels at a slow rate stays below both tests.")

# ================================================================== 7. robustness
H1("7. Robustness: edge cases and how the code handles them")
table([
    ["Situation", "What could go wrong", "How it is handled (where)"],
    ["SYN with ECN bits (“SEC”)", "Scan / flood / SSH rules compared flags == “S” and missed it (evasion).", f"Rules use {c('p.flags')}, which drops E and C ({c('models.py')} PacketSummary.flags)."],
    ["Short frame with padding", "Padding zeros were treated as application data.", f"{c('app_data()')} cuts the Padding layer."],
    ["ICMP error quoting a TCP/UDP header", "Could be counted as real TCP/UDP traffic.", f"{c('haslayer')} matches exact classes; TCPerror/UDPerror stay ICMP (tested)."],
    ["Truncated or malformed packet", "Decoder exception stops a replay.", f"Scapy parses what it can; {c('handle_raw')} catches anything else, counts {c('decode_errors')}."],
    ["A bug in one rule", "Other rules never see the packet.", f"{c('DetectionEngine.process')} isolates each rule, counts {c('rule_errors')}."],
    ["Wrong interface / no root", "Capture thread dies silently; IDS looks alive but sees nothing.", f"{c('Sniffer.start')} raises CaptureError with the reason."],
    ["Wi-Fi card disappears while running", "Same as above, later.", f"Ticker checks {c('Sniffer.alive')} every second, logs once; stats show capture_error."],
    ["Packet flood", "Capture falls behind, kernel drops packets.", "Capture thread only queues; drops counted, never blocks."],
    ["Flood from random fake IPs", "Counters grow without limit.", f"{c('prune()')} at 50,000 keys; cooldown table cleared at 100,000."],
    ["Same packet on two bridges (lab)", "Every count doubled.", f"Ingress check {c('_is_ingress')}."],
    ["IPv6 reverse DNS names", "False DNS-tunnelling alerts on every IPv6 network.", "Reverse zones skipped."],
    ["Victim's replies to a scan", "Victim looks like a scanner.", "Only probe flag patterns count (S, F, none, FPU)."],
    ["Your own router in local mode", "Could be blocked with --block; gateway spoofing seen late.", "Router MAC pinned as static; own and router IP whitelisted."],
], [36, 56, 78])
P(f"Every row has an automated test in {c('tests/unit/test_robustness.py')}, {c('test_rules.py')} or "
  f"{c('test_decoder.py')}.")

# ================================================================== 8. testing
H1("8. How it is tested")
table([
    ["What", "File", "How"],
    ["Decoder", c("tests/unit/test_decoder.py"), "Build packets with Scapy, serialise and parse them like a capture, check every field."],
    ["Each rule", c("tests/unit/test_rules.py"), "Fires above the threshold, stays quiet below, ignores normal look-alike traffic."],
    ["Edge cases", c("tests/unit/test_robustness.py"), "ECN evasion, padding, ICMP errors, malformed packets, crashing rule, bad interface, reverse DNS."],
    ["Sliding windows", c("tests/unit/test_window.py"), "Counts, expiry and pruning."],
    ["Whole pipeline", c("tests/unit/test_pipeline.py"), "Replays 11 synthetic and 9 real-tool pcaps (nmap, hping3, hydra, arpspoof, curl, dig) and compares with expected.json; 15 min of normal traffic must give 0 alerts."],
    ["Wireshark agreement", c("tools/compare_wireshark.py"), "Decodes a pcap with NetGuard and with tshark and compares every field."],
], [30, 52, 88])
pre("""  .venv/bin/pytest -q                                              # all tests, about 15 s
  python -m netguard replay tests/pcaps/real/real_portscan.pcap    # one recorded attack, prints alerts
  ./run_live.sh --no-api --show-packets                            # live: every packet and alert""")

# ================================================================== 9. Q&A
H1("9. Questions you may be asked, with answers")
QA = [
    ("Why do you use Scapy?", "It decodes every protocol header in a few readable lines, it is the standard packet library for teaching, and it can both capture live and read pcap files, so the same code serves the lab, the tests and the demo."),
    ("What is promiscuous mode and why do you need root?", "Normally a network card passes up only frames addressed to its own MAC. In promiscuous mode it passes up every frame it sees. Opening a raw capture socket and switching modes are privileged operations on Linux, so capture needs root (sudo)."),
    ("What does the BPF filter “ip or arp” do?", "It is compiled into the kernel and drops every packet that is not IPv4 or ARP before it is copied to Python. That saves CPU and memory; NetGuard does not analyse IPv6."),
    ("Why is there a queue between capture and detection?", "So the capture thread never waits for slow work. During a flood it only counts and queues each packet; the detector thread does decoding and rules. If the queue is full the packet is counted as dropped instead of blocking capture."),
    ("Where does the packet timestamp come from, and why does it matter?", "From the packet itself (pkt.time, set by the kernel or stored in the pcap), not from time.time(). All windows use it, so replaying a pcap gives exactly the same alerts every time, and tests are deterministic."),
    ("What is a PacketSummary and why not pass Scapy packets to rules?", "A small dataclass with only the fields rules need. Rules then do not depend on Scapy, can be tested with hand-made packets, and are easier to read."),
    ("How do you decide if a TCP packet is a SYN?", "PacketSummary.flags == \"S\": the TCP flags without the two ECN bits. A SYN-ACK is \"SA\" and is not a SYN. Ignoring ECN prevents an attacker from hiding a scan by adding the E/C bits."),
    ("What is a sliding window?", "A count of events in the last W seconds that moves with time. NetGuard stores event times per key in a deque, removes times older than now − W from the left, and the length is the count."),
    ("Why a deque?", "Appending on the right and removing on the left are both O(1), and events arrive in time order, so the oldest is always on the left."),
    ("Difference between SlidingCounter and DistinctCounter?", "SlidingCounter counts events (how many SYNs). DistinctCounter counts different values (how many different ports or hosts), using a Counter of how often each value is still in the window."),
    ("How does the port-scan rule avoid flagging the victim?", "It only counts probe flag patterns (S, F, none, FPU) sent by the scanner. The victim's replies are SA or RA and are ignored."),
    ("How do you detect a stealth XMAS scan?", "XMAS packets have FIN, PSH and URG set: flags \"FPU\". That is one of the probe patterns, so each port probed with it counts towards the 15-port limit."),
    ("How do you tell a SYN flood from a busy legitimate client?", "By the handshake completion ratio. A real client answers each SYN-ACK with an ACK, so ACKs ≈ SYNs. A flood never sends the ACK. The rule needs more than 100 SYN/s and fewer than 20 % completed handshakes."),
    ("Why does the distributed SYN-flood alert not block anyone?", "With spoofed random source addresses, the sources are fake; blocking them would block innocent hosts and would not stop the flood. It alerts the dashboard only."),
    ("How is a ping sweep different from an ICMP flood?", "A flood is many pings to one host (count per source). A sweep is pings to many different hosts (distinct destinations per source)."),
    ("How does ARP spoofing detection work?", "NetGuard remembers which MAC owns each IP. A claim that a known IP is at a different MAC is spoofing (unless a learned owner has been silent over 5 minutes). Also, a MAC that recently owned one IP and now claims a second one is impersonation. Gateways and, in local mode, your router are static bindings that can never change."),
    ("Why do you block ARP spoofers by MAC and not IP?", "The IP in a spoofed ARP packet belongs to the victim (the gateway). Blocking it would cut off the gateway. The attacker's real identity on the LAN is its MAC."),
    ("Why is the FTP brute-force attacker the destination of the packet?", "The rule reads the server's reply “530 Login incorrect”, which goes from the server to the attacker. So the attacker is the receiver; the rule swaps the roles in the alert."),
    ("How can you detect SSH brute force if SSH is encrypted?", "By connection behaviour, not content: OpenSSH allows only a few tries per connection, so guessing tools open many new connections. More than 8 new connections (SYN to port 22) from one source in 60 s is flagged."),
    ("Why URL-decode twice in the web rule?", "Attackers double-encode (%2527 → %27 → ') to slip past filters that decode once. Decoding twice and unescaping HTML entities reveals the real text before matching."),
    ("Can NetGuard see attacks inside HTTPS?", "No. HTTPS is encrypted, so the payload cannot be read. Only plain HTTP (ports 80/8080) is inspected."),
    ("What is Shannon entropy and how do you use it?", "The average bits of information per character: −Σ p·log2(p). English-like labels score about 2.5–3.3, random base32/base64 data about 4 or more. A DNS label of 20+ characters above 3.8 bits/char is reported as tunnelling."),
    ("Why skip .ip6.arpa names?", "IPv6 reverse lookups are always about 72 characters of single hex digits, sent by normal computers (e.g. mDNS). They would trip the length test on every IPv6 network, and they cannot carry free-form data."),
    ("What is the cooldown and why is it 1 second?", "The same rule alerts the same attacker with the same severity at most once per second. That keeps the dashboard readable but still lets risk points add up: a HIGH attack goes 40 → 80 in about a second and is blocked within the 2-second target."),
    ("What happens if a rule has a bug?", "The engine catches the exception, logs it with the rule name and packet, counts it in rule_errors, and continues with the other rules. Detection keeps working."),
    ("What happens if the network card disappears?", "Scapy's capture thread stops with an error. Sniffer.alive becomes False; the ticker logs “packet capture stopped: reason” once and the dashboard stats show capture_alive false and the error. At start-up, a wrong interface raises CaptureError with the reason."),
    ("Why might a packet be counted twice in the lab, and how do you prevent it?", "The host routes between lab bridges, so a routed packet is captured on the bridge where it enters and where it leaves. NetGuard analyses it only on the bridge whose subnet contains the source IP (the ingress check)."),
    ("How would you add a new rule?", "Write rules/<name>.py with a Rule subclass and a process() method, add it to ALL_RULES in rules/__init__.py, add its section under rules: in config.yaml, and add tests in tests/unit/test_rules.py."),
    ("How do you change a threshold?", "Edit the number in config.yaml (e.g. rules.portscan.distinct_ports) and restart; the rule reads it with cfg.get(). No code change is needed."),
    ("How do you prove the decoder is correct?", "tools/compare_wireshark.py decodes the same pcap with NetGuard and with tshark (Wireshark) and compares IPs, ports, flags, ICMP type and ARP fields packet by packet; tests/unit/test_decoder.py checks each field."),
    ("Why is memory bounded during a flood with random sources?", "Counters prune keys whose newest event has left the window once 50,000 keys exist, and the cooldown table is cleared above 100,000 entries."),
    ("What are the main limitations?", "No IPv6 analysis; encrypted traffic (HTTPS, SSH content) cannot be inspected; slow attacks below the thresholds are missed; horizontal port scans are not covered by the port-scan rule; payload is limited to the first 1024 bytes of a packet; ARP spoofing of a host never seen before can be learned as true."),
]
for q, a in QA:
    story.append(KeepTogether([Paragraph(escape(q), qstyle), Paragraph(escape(a), astyle)]))

# ================================================================== build
def on_page(canvas, doc):
    if doc.page == 1:
        return
    canvas.saveState()
    canvas.setFont("Sans", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "NetGuard · Packet capture, decoding and detection")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"page {doc.page}")
    canvas.setStrokeColor(RULE)
    canvas.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
    canvas.restoreState()


class Doc(SimpleDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Heading):
            self.notify("TOCEntry", (f.toc_level, f.plain, self.page))


doc = Doc(str(OUT), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
          title="NetGuard: Packet Capture, Decoding and Detection Rules", author="Group 7",
          subject="How the capture, decoder and detection code works")
doc.multiBuild(story, onFirstPage=on_page, onLaterPages=on_page)
print("wrote", OUT)
