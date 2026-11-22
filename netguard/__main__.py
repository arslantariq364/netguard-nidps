"""NetGuard command line.

  sudo .venv/bin/python -m netguard run                 live capture on the lab bridges + dashboard
  sudo .venv/bin/python -m netguard run --no-api        live capture, alerts printed in the terminal only
  python -m netguard replay tests/pcaps/portscan.pcap   offline: replay a capture, print alerts
  python -m netguard replay tests/pcaps/all_attacks.pcap --serve --realtime
                                                        replay into the dashboard (any OS, no root)
  python -m netguard initdb                             create the database tables
"""

from __future__ import annotations

import argparse
import logging
import sys
import threading
import time

from .config import load_config
from .db.repo import Database
from .respond.firewall import Firewall, make_backend

log = logging.getLogger("netguard")


def open_database(url: str, allow_fallback: bool = True) -> Database | None:
    db = Database(url)
    if db.ping():
        db.create_all()
        log.info("database: %s", db.engine.url.render_as_string(hide_password=True))
        return db
    if not allow_fallback:
        raise SystemExit(f"cannot reach database {url}")
    fallback = "sqlite:///netguard.db"
    log.warning("cannot reach %s (is `docker compose up -d db` running?); falling back to %s",
                db.engine.url.render_as_string(hide_password=True), fallback)
    db = Database(fallback)
    db.create_all()
    return db


def gateway_bindings(ifaces: list[str]) -> dict[str, str]:
    """The host's own IP/MAC on every sniffed bridge = the gateway of that lab subnet.
    These become static ARP bindings, so spoofing the gateway is always detected."""
    from scapy.arch import get_if_addr, get_if_hwaddr

    out = {}
    for name in ifaces:
        try:
            ip, mac = get_if_addr(name), get_if_hwaddr(name)
            if ip and ip != "0.0.0.0":
                out[ip] = mac.lower()
        except Exception:
            log.warning("interface %s not found (is the Docker lab up?)", name)
    return out


def serve(ng, cfg, host: str | None, port: int | None) -> None:
    import uvicorn

    from .api.app import create_app

    host = host or cfg.api_host
    port = port or cfg.api_port
    print(f"\n  NetGuard dashboard: http://{host}:{port}/    API docs: http://{host}:{port}/docs\n", flush=True)
    uvicorn.run(create_app(ng), host=host, port=port, log_level="warning")


def cmd_run(args) -> int:
    from scapy.interfaces import get_if_list

    from .capture.sniffer import Sniffer
    from .runtime import NetGuard

    cfg = load_config(args.config)
    ifaces = args.iface or [i.name for i in cfg.interfaces]
    available = set(get_if_list())
    missing = [i for i in ifaces if i not in available]
    if missing:
        print(f"interfaces not found: {', '.join(missing)}. Start the lab first: "
              "cd lab && docker compose up -d && sudo ./setup_host.sh", file=sys.stderr)
        return 2

    firewall = Firewall(make_backend("dry-run" if args.dry_run else cfg.firewall_mode),
                        cfg.firewall_chain, cfg.firewall_parent_chains)
    firewall.setup()
    db = open_database(cfg.db_url)
    if db:
        db.close_open_blocks(time.time(), "restart")
        db.save_rules(cfg)
    ng = NetGuard(cfg, firewall, db, arp_static=gateway_bindings(ifaces), mode="live")
    sniffer = Sniffer(ifaces, ng.handle_raw, cfg.bpf, cfg.queue_size)
    ng.sniffer = sniffer
    ng.start()
    sniffer.start()
    try:
        if args.no_api:
            print("NetGuard running, alerts below. Ctrl+C to stop.", flush=True)
            while True:
                time.sleep(1)
        else:
            serve(ng, cfg, args.host, args.port)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        ng.stop()
        if db:
            db.close_open_blocks(time.time(), "shutdown")
        firewall.teardown()
        print("NetGuard stopped; all blocks removed.")
    return 0


def cmd_replay(args) -> int:
    from scapy.utils import PcapReader

    from .runtime import NetGuard

    cfg = load_config(args.config)
    firewall = Firewall(make_backend("dry-run"), cfg.firewall_chain, cfg.firewall_parent_chains)
    db = open_database(cfg.db_url) if args.db or args.serve else None
    ng = NetGuard(cfg, firewall, db, mode="replay", print_alerts=not args.quiet)

    def feed() -> None:
        while True:
            replay_once()
            if not args.loop:
                break
            log.info("loop: replaying again in 5 s (blocks and scores are reset)")
            time.sleep(5)
            ng.reset()

    def replay_once() -> None:
        from scapy.layers.inet import IP

        cursor = time.time()
        for i, pcap in enumerate(args.pcap):
            new_ip = f"198.51.100.{50 + i}" if args.spread_attacker else None
            first = None
            last = cursor
            with PcapReader(pcap) as reader:
                for pkt in reader:
                    if new_ip and pkt.haslayer(IP):
                        # demo: every capture gets its own attacker, so blocks accumulate in the ACL
                        ip = pkt[IP]
                        if ip.src == args.spread_attacker:
                            ip.src = new_ip
                        if ip.dst == args.spread_attacker:
                            ip.dst = new_ip
                    if args.realtime:
                        # each file starts where the previous ended; times shifted to "now"
                        first = float(pkt.time) if first is None else first
                        last = cursor + (float(pkt.time) - first) / args.speed
                        delay = last - time.time()
                        if delay > 0:
                            time.sleep(delay)
                        pkt.time = last
                    ng.handle_raw(pkt)
            cursor = max(last, time.time()) + (args.gap if args.realtime else 0)
            if args.realtime and i < len(args.pcap) - 1:
                time.sleep(max(0.0, cursor - time.time()))
        log.info("replay finished: %d packets, %d alerts", ng.traffic.total_packets, ng.alert_count)

    if args.serve:
        ng.start()
        threading.Thread(target=feed, name="replay", daemon=True).start()
        try:
            serve(ng, cfg, args.host, args.port)
        finally:
            ng.stop()
        return 0

    if db:
        ng.writer.start()
    feed()
    if db:
        ng.writer.stop()
    counts: dict[str, int] = {}
    for a in ng.recent_alerts:
        counts[a["attack"]] = counts.get(a["attack"], 0) + 1
    print(f"\n{ng.traffic.total_packets} packets, {ng.alert_count} alerts, "
          f"{len(firewall.blocks)} would be blocked: {counts}")
    if firewall.blocks:
        print("\nGenerated Cisco ACL:\n" + ng.acl_text())
    return 0


def cmd_initdb(args) -> int:
    cfg = load_config(args.config)
    db = open_database(cfg.db_url, allow_fallback=False)
    db.save_rules(cfg)
    print("tables ready in", db.engine.url.render_as_string(hide_password=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="netguard", description="NetGuard IDPS")
    p.add_argument("-c", "--config", help="path to config.yaml")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="live capture (needs root)")
    r.add_argument("-i", "--iface", action="append", help="interface to sniff (repeatable)")
    r.add_argument("--no-api", action="store_true", help="terminal only, no dashboard")
    r.add_argument("--dry-run", action="store_true", help="print iptables commands instead of running them")
    r.add_argument("--host")
    r.add_argument("--port", type=int)
    r.set_defaults(func=cmd_run)

    rp = sub.add_parser("replay", help="replay pcap file(s) through the detector")
    rp.add_argument("pcap", nargs="+")
    rp.add_argument("--serve", action="store_true", help="also start the dashboard")
    rp.add_argument("--realtime", action="store_true", help="replay at the original speed")
    rp.add_argument("--speed", type=float, default=1.0, help="with --realtime: 2 = twice as fast")
    rp.add_argument("--gap", type=float, default=6.0, help="with --realtime: seconds between files")
    rp.add_argument("--spread-attacker", metavar="IP",
                    help="demo: rewrite this attacker IP to 198.51.100.50, .51, ... (one per file)")
    rp.add_argument("--loop", action="store_true", help="with --serve: replay again and again (demo mode)")
    rp.add_argument("--db", action="store_true", help="store alerts in the database")
    rp.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    rp.add_argument("--host")
    rp.add_argument("--port", type=int)
    rp.set_defaults(func=cmd_replay)

    i = sub.add_parser("initdb", help="create database tables")
    i.set_defaults(func=cmd_initdb)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s", datefmt="%H:%M:%S")
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
