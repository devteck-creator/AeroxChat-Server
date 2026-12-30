"""Anrufe ueber den Server (ab App 2.13.0): reicht verschluesselte Pakete zwischen zwei Handys weiter.

Nur wenn beide das in der App eingeschaltet haben. Der Anrufer denkt sich eine zufaellige Raumnummer aus und schickt sie dem
Angerufenen im verschluesselten Klingeln. Beide verbinden sich hierher und nennen sie. Der Server verbindet je einen Anrufer
("host") mit einem Angerufenen ("guest") und reicht Pakete von genau 300 Byte durch. Die Schluessel kennt er nicht, eine Aerox-ID
bekommt er hier nicht genannt. Er sieht aber beide IP-Adressen, wann das Gespraech beginnt und wie lange es dauert.

Alles liegt nur im RAM und nur solange die Verbindung steht. Es wird nichts protokolliert.
"""
import asyncio
import ipaddress
import os
import time
from collections import Counter
from typing import Dict, List, Optional

FRAME = 300
TOKEN = 32
HOST, GUEST = 0, 1

HELLO_SECONDS = 10.0      # So lange darf es dauern, bis die Raumnummer da ist.
HOST_WAIT_SECONDS = 120.0  # Der Anrufer wartet, waehrend es klingelt. Danach verbindet sich die App neu.
GUEST_WAIT_SECONDS = 10.0
IDLE_SECONDS = 20.0       # In einem Gespraech kommt alle 60 ms etwas.
SEND_SECONDS = 10.0
MAX_SECONDS = 12 * 3600.0
MAX_CONNECTIONS = 400     # alle zusammen, ein Gespraech braucht etwa 6
MAX_PER_ADDRESS = 24      # auch mehrere Handys hinter einem Anschluss
RATE_PER_SECOND = 40.0    # die App schickt knapp 17 Pakete je Sekunde
BURST = 800.0             # nach einem Aussetzer kommt der Rueckstand auf einmal

# Der Container mit dem Onion-Dienst, siehe docker-compose.yml. Von dort kommt alles ohne Caddy, also ohne echte Absenderadresse.
ONION_PEER = os.environ.get("AEROX_ONION_PEER") or "10.231.77.3"
ONION = "onion"


class Peer:
    def __init__(self, ws, role: int):
        self.ws, self.role = ws, role
        self.other: Optional["Peer"] = None
        self.paired = asyncio.Event()


def client_address(headers) -> Optional[str]:
    """Adresse, wie Caddy sie meldet. Bei IPv6 zaehlt der ganze Anschluss (/64). None: unbekannt."""
    raw = (headers.get("x-forwarded-for") or "").split(",")[-1].strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    return raw if ip.version == 4 else str(ipaddress.ip_network((ip, 64), strict=False))


def caller(scope) -> Optional[str]:
    """Von wo eine Verbindung kommt: ein Anschluss oder ONION fuer alles ueber Tor zusammen. Dort sind Host und X-Forwarded-For frei
    erfunden, zaehlen darf nur die Gegenstelle."""
    peer = (scope.get("client") or ("",))[0]
    if peer == ONION_PEER:
        return ONION
    return client_address({k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []})


class CallRelay:
    def __init__(self):
        self.count = 0
        self.per_address: Counter = Counter()
        self.waiting: Dict[bytes, List[Peer]] = {}

    async def serve(self, ws) -> None:
        # Ueber den Onion-Dienst gibt es diesen Weg nicht: Wer Tor hat, telefoniert ohne den Server.
        address = caller(ws.scope)
        if address == ONION or (ws.headers.get("host") or "").split(":")[0].endswith(".onion") or self.count >= MAX_CONNECTIONS \
                or (address and self.per_address[address] >= MAX_PER_ADDRESS):
            await ws.close(code=1013)
            return
        self.count += 1
        if address:
            self.per_address[address] += 1
        try:
            await ws.accept()
            await self._run(ws)
        finally:
            self.count -= 1
            if address:
                self.per_address[address] -= 1
                if self.per_address[address] <= 0:
                    del self.per_address[address]

    async def _run(self, ws) -> None:
        hello = await self._receive(ws, HELLO_SECONDS)
        if hello is None or len(hello) != 1 + TOKEN or hello[0] not in (HOST, GUEST):
            await self._close(ws)
            return
        me, token = Peer(ws, hello[0]), hello[1:]
        try:
            self._enter(token, me)
            if me.role == GUEST and not me.other:
                try:
                    await asyncio.wait_for(me.paired.wait(), GUEST_WAIT_SECONDS)
                except asyncio.TimeoutError:
                    return
            await self._forward(me)
        finally:
            self._leave(token, me)
            # Endet eine Seite, endet auch die andere.
            if me.other:
                await self._close(me.other.ws)
            await self._close(ws)

    def _enter(self, token: bytes, me: Peer) -> None:
        queue = self.waiting.get(token, [])
        # Der neueste zuerst: Nach einem Netzwechsel haengen aeltere Verbindungen oft noch tot in der Liste.
        for other in reversed(queue):
            if other.role != me.role:
                self._leave(token, other)
                me.other, other.other = other, me
                me.paired.set()
                other.paired.set()
                return
        self.waiting.setdefault(token, []).append(me)

    def _leave(self, token: bytes, peer: Peer) -> None:
        queue = self.waiting.get(token)
        if queue and peer in queue:
            queue.remove(peer)
        if not queue:
            self.waiting.pop(token, None)

    async def _forward(self, me: Peer) -> None:
        end = time.monotonic() + MAX_SECONDS
        budget, last = BURST, time.monotonic()
        while time.monotonic() < end:
            frame = await self._receive(me.ws, IDLE_SECONDS if me.other else HOST_WAIT_SECONDS)
            if frame is None or len(frame) != FRAME or not me.other:
                return
            now = time.monotonic()
            budget, last = min(BURST, budget + (now - last) * RATE_PER_SECOND), now
            if budget < 1:
                continue  # Viel mehr als ein Gespraech braucht: verwerfen.
            budget -= 1
            try:
                await asyncio.wait_for(me.other.ws.send_bytes(frame), SEND_SECONDS)
            except Exception:
                return

    @staticmethod
    async def _receive(ws, seconds: float) -> Optional[bytes]:
        """None: getrennt, zu lange still oder kein Binaerpaket."""
        try:
            message = await asyncio.wait_for(ws.receive(), seconds)
        except Exception:
            return None
        return message.get("bytes") if message.get("type") == "websocket.receive" else None

    @staticmethod
    async def _close(ws) -> None:
        try:
            await asyncio.wait_for(ws.close(code=1000), SEND_SECONDS)
        except Exception:
            pass  # schon getrennt
