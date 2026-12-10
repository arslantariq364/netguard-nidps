"""End to end without a network: pcap -> decoder -> engine -> responder -> database -> API."""

import json
import os
import time
from pathlib import Path

import pytest
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient
from scapy.utils import rdpcap

from netguard.api.app import create_app
from netguard.db.repo import Database
from netguard.models import PacketSummary
from netguard.respond.firewall import DryRunBackend, Firewall
from netguard.runtime import NetGuard
from tests.conftest import pkt

PCAPS = Path(__file__).resolve().parents[1] / "pcaps"
EXPECTED = json.loads((PCAPS / "expected.json").read_text())
EXPECTED.update({f"real/{k}": v for k, v in json.loads((PCAPS / "real" / "expected.json").read_text()).items()})


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_pcap_replay(cfg, name):
    """Every attack capture (synthetic and real-tool) raises exactly its expected rule;
    15 minutes of normal traffic raises nothing."""
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, mode="replay", print_alerts=False)
    rules = set()
    for p in rdpcap(str(PCAPS / name)):
        rules.update(a.rule_id for a in ng.handle_raw(p))
    assert rules == set(EXPECTED[name])


def test_attacker_blocked_within_2_seconds_of_first_alert(cfg):
    """Proposal target O4: an ongoing attack crosses the block line within 2 s."""
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, print_alerts=False)
    first = None
    for p in rdpcap(str(PCAPS / "synflood.pcap")):
        for a in ng.handle_raw(p):
            first = first or a.ts
            if a.action.startswith("BLOCKED"):
                assert a.ts - first < 2.0
                return
    pytest.fail("attacker never blocked")


def test_ingress_dedupe(cfg):
    """A routed packet appears on both bridges; it must be analysed once."""
    from netguard.config import InterfaceConfig

    cfg.interfaces = [InterfaceConfig("ng-inet", "198.51.100.0/24"), InterfaceConfig("ng-dmz", "172.16.0.64/28")]
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, print_alerts=False)
    ng.handle_packet(pkt(iface="ng-inet"))
    ng.handle_packet(pkt(iface="ng-dmz"))  # same packet after routing
    assert ng.traffic.total_packets == 1 and ng.ingress_skipped == 1


@pytest.fixture
def live(cfg):
    from netguard.db import schema

    db = Database(os.environ.get("NETGUARD_TEST_PG_URL", "sqlite://"))
    schema.metadata.drop_all(db.engine)  # every test starts with empty tables
    db.create_all()
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=db, print_alerts=False)
    ng.writer.start()
    yield ng
    ng.writer.stop()


def scan(ng, src="198.51.100.50", t0=None):
    t0 = t0 or time.time()
    for i in range(1200):  # 1200 ports at 500/s
        ng.handle_packet(pkt(ts=t0 + i * 0.002, src_ip=src, dport=i + 1))


def test_api_end_to_end(live):
    client = TestClient(create_app(live), headers={"X-NetGuard": "1"})
    with client:
        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "hello"
            scan(live)
            types = {ws.receive_json()["type"] for _ in range(3)}
            assert {"alert", "block"} <= types
        live.writer._flush()

        alerts = client.get("/api/alerts", params={"attack": "scan"}).json()
        assert len(alerts) == 2 and alerts[0]["risk_score"] >= 70  # HIGH 40 + CRITICAL 70, capped 100
        assert alerts[0]["src_ip"] == "198.51.100.50"

        blocks = client.get("/api/blocks").json()
        assert blocks[0]["key"] == "ip:198.51.100.50"
        assert blocks[0]["cisco_acl"] == "deny ip host 198.51.100.50 any"
        assert "deny ip host 198.51.100.50 any" in client.get("/api/acl").text
        assert client.get("/api/scores").json()[0]["score"] >= 70

        assert client.post("/api/blocks/ip:198.51.100.50/unblock").status_code == 200
        assert client.get("/api/blocks").json() == []
        assert client.post("/api/blocks/ip:198.51.100.50/unblock").status_code == 404
        assert client.post("/api/blocks/garbage/unblock").status_code == 400

        assert client.get("/api/stats").json()["alerts"] == 2
        assert len(client.get("/api/rules").json()) == 9
        assert client.get("/").status_code == 200  # dashboard served


def test_api_refuses_other_websites(live):
    """Any page open in the browser can send requests to 127.0.0.1; only the dashboard may act."""
    client = TestClient(create_app(live))
    with client:
        scan(live)
        url = "/api/blocks/ip:198.51.100.50/unblock"
        assert client.post(url).status_code == 403  # no X-NetGuard header (plain form / fetch)
        assert client.post("/api/reset").status_code == 403
        evil = {"X-NetGuard": "1", "Origin": "http://evil.example"}
        assert client.post(url, headers=evil).status_code == 403
        assert client.post(url, headers={"X-NetGuard": "1", "Origin": "null"}).status_code == 403
        assert client.post(url, headers={"X-NetGuard": "1", "Origin": "file://testserver"}).status_code == 403
        rebind = {"Host": "evil.example:8000"}  # DNS rebinding: evil.example resolved to 127.0.0.1
        assert client.get("/api/alerts", headers=rebind).status_code == 403
        assert live.firewall.blocks  # still blocked
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws", headers={"Origin": "http://evil.example"}) as ws:
                ws.receive_json()
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws", headers={"Origin": "null"}) as ws:
                ws.receive_json()
        ok = {"X-NetGuard": "1", "Origin": "http://TESTSERVER"}
        assert client.post(url, headers=ok).status_code == 200


def test_alert_summary_since_without_db(cfg):
    ng = NetGuard(cfg, Firewall(DryRunBackend()), db=None, print_alerts=False)
    scan(ng, src="198.51.100.50", t0=100.0)
    scan(ng, src="198.51.100.51", t0=200.0)
    client = TestClient(create_app(ng), headers={"X-NetGuard": "1"})
    with client:
        assert client.get("/api/alerts/summary").json() == {"Port Scan": 4}
        assert client.get("/api/alerts/summary", params={"since": 150.0}).json() == {"Port Scan": 2}
        assert client.get("/api/alerts/summary", params={"since": 300.0}).json() == {}


def test_unblock_normalizes_mac_case(live):
    live.firewall.block("mac:02:42:ac:10:00:14", "ARP Spoofing", now=time.time(), ttl=600)
    client = TestClient(create_app(live), headers={"X-NetGuard": "1"})
    with client:
        r = client.post("/api/blocks/mac:02:42:AC:10:00:14/unblock")
        assert r.status_code == 200
        assert r.json() == {"ok": True, "key": "mac:02:42:ac:10:00:14"}
        assert client.get("/api/blocks").json() == []


def test_api_validates_positive_query_bounds(live):
    client = TestClient(create_app(live), headers={"X-NetGuard": "1"})
    with client:
        assert client.get("/api/traffic", params={"seconds": 0}).status_code == 422
        assert client.get("/api/traffic", params={"seconds": -5}).status_code == 422
        assert client.get("/api/alerts", params={"limit": 0}).status_code == 422
        assert client.get("/api/alerts", params={"limit": -1}).status_code == 422


def test_timer_unblocks_after_ttl(live):
    scan(live, t0=time.time() - 700)  # blocked 700 s ago, TTL 600 s
    assert live.firewall.blocks
    live.tick()
    assert not live.firewall.blocks


def test_reset_clears_everything(live):
    scan(live)
    live.reset()
    assert not live.firewall.blocks and live.risk.top(time.time()) == []


def test_alert_history_filters(live):
    scan(live, src="198.51.100.50")
    live.writer._flush()
    db = live.db
    assert db.query_alerts(severity="HIGH")
    assert db.query_alerts(ip="198.51.100.50")
    assert db.query_alerts(ip="10.9.9.9") == []
    assert db.query_alerts(ip="198.51.100.0/24")  # subnet search: INET on PostgreSQL, Python on SQLite
    assert db.query_alerts(ip="10.0.0.0/8") == []
    assert db.alert_counts() == {"Port Scan": 2}


def test_packet_summary_is_the_contract():
    fields = set(PacketSummary.__dataclass_fields__)
    for needed in ("ts", "src_ip", "dst_ip", "sport", "dport", "tcp_flags", "icmp_type", "arp_psrc", "payload"):
        assert needed in fields
