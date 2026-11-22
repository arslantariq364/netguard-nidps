"""Capture: put the network cards in promiscuous mode and receive every packet.

The Scapy callback only puts the raw packet on a queue (fast); decoding and detection run
in a separate thread. This is the proposal's own answer to "Scapy drops packets during
floods" (Risks table): the capture thread never waits for the slow work.
"""

from __future__ import annotations

import logging
import queue
import threading
from collections.abc import Callable

from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer

log = logging.getLogger("netguard.capture")


class Sniffer:
    def __init__(
        self,
        ifaces: list[str],
        on_packet: Callable[[Packet], None],
        bpf: str = "ip or arp",
        queue_size: int = 200_000,
    ) -> None:
        self.ifaces = ifaces
        self.bpf = bpf
        self.on_packet = on_packet
        self.queue: queue.Queue[Packet] = queue.Queue(maxsize=queue_size)
        self.captured = 0
        self.dropped = 0
        self._stop = threading.Event()
        self._sniffer: AsyncSniffer | None = None
        self._worker: threading.Thread | None = None

    def _enqueue(self, pkt: Packet) -> None:
        self.captured += 1
        try:
            self.queue.put_nowait(pkt)
        except queue.Full:
            self.dropped += 1

    def _work(self) -> None:
        while not self._stop.is_set():
            try:
                pkt = self.queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self.on_packet(pkt)
            except Exception:  # one bad packet must never stop the IDS
                log.exception("error while handling packet")

    def start(self) -> None:
        log.info("sniffing on %s (filter %r)", ", ".join(self.ifaces), self.bpf)
        self._worker = threading.Thread(target=self._work, name="detector", daemon=True)
        self._worker.start()
        self._sniffer = AsyncSniffer(
            iface=self.ifaces if len(self.ifaces) > 1 else self.ifaces[0],
            filter=self.bpf,
            prn=self._enqueue,
            store=False,
        )
        self._sniffer.start()

    def stop(self) -> None:
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                log.debug("sniffer already stopped", exc_info=True)
        self._stop.set()
        if self._worker is not None:
            self._worker.join(timeout=2)

    @property
    def backlog(self) -> int:
        return self.queue.qsize()
