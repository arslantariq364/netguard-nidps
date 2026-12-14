"""Contract tests for the typed models in ``netguard.models``.

These cover the producer/consumer boundary between capture, the
rule engine, persistence and the dashboard: the enum wire values,
the JSON alert payload, default mutable-state isolation and the
immutability of captured packet metadata.
"""

from __future__ import annotations

import dataclasses

import pytest

from netguard.models import (
    Alert,
    PacketInfo,
    Protocol,
    RuleMatch,
    RuleName,
    Severity,
)


def test_protocol_values_are_wire_stable() -> None:
    assert Protocol.TCP == "tcp"
    assert Protocol.UDP == "udp"
    assert Protocol.ICMP == "icmp"
    assert Protocol.ARP == "arp"
    assert Protocol.OTHER == "other"


def test_severity_values_are_wire_stable() -> None:
    assert {s.value for s in Severity} == {
        "info",
        "low",
        "medium",
        "high",
        "critical",
    }


def test_rule_names_are_unique() -> None:
    values = [rule.value for rule in RuleName]
    assert len(values) == len(set(values))


def test_alert_defaults_are_isolated_between_instances() -> None:
    first = Alert(
        rule=RuleName.PORT_SCAN,
        src_ip="192.0.2.1",
        dst_ip="198.51.100.1",
        description="scan",
    )
    second = Alert(
        rule=RuleName.PORT_SCAN,
        src_ip="192.0.2.2",
        dst_ip="198.51.100.1",
        description="scan",
    )
    first.metadata["ports"] = 20
    assert second.metadata == {}


def test_alert_payload_shape() -> None:
    alert = Alert(
        rule=RuleName.SYN_FLOOD,
        src_ip="192.0.2.1",
        dst_ip="198.51.100.1",
        description="flood",
        severity=Severity.HIGH,
        protocol=Protocol.TCP,
        dst_port=80,
    )
    payload = alert.as_dict()
    assert payload["rule"] == "syn_flood"
    assert payload["severity"] == "high"
    assert payload["protocol"] == "tcp"
    assert payload["dst_port"] == 80
    assert payload["blocked"] is False
    assert payload["timestamp"].endswith("+00:00")


def test_alert_rejects_invalid_ip() -> None:
    with pytest.raises(ValueError, match="invalid IP address"):
        Alert(
            rule=RuleName.PORT_SCAN,
            src_ip="not-an-ip",
            dst_ip="198.51.100.1",
            description="scan",
        )


def test_alert_rejects_out_of_range_port() -> None:
    with pytest.raises(ValueError, match="invalid dst_port"):
        Alert(
            rule=RuleName.PORT_SCAN,
            src_ip="192.0.2.1",
            dst_ip="198.51.100.1",
            description="scan",
            dst_port=70_000,
        )


def test_packet_info_is_frozen() -> None:
    packet = PacketInfo(
        timestamp=0.0,
        src_ip="192.0.2.1",
        dst_ip="198.51.100.1",
        protocol=Protocol.TCP,
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        packet.src_ip = "192.0.2.9"  # type: ignore[misc]


def test_packet_info_payload_includes_tcp_flags() -> None:
    packet = PacketInfo(
        timestamp=0.0,
        src_ip="192.0.2.1",
        dst_ip="198.51.100.1",
        protocol=Protocol.TCP,
        tcp_flags=frozenset({"S"}),
    )
    assert packet.as_dict()["tcp_flags"] == ["S"]


def test_rule_match_is_a_lightweight_pair() -> None:
    match = RuleMatch(rule=RuleName.DNS_TUNNELING, description="long query")
    assert match.rule is RuleName.DNS_TUNNELING
    assert match.description == "long query"
