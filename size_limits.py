"""Groessenlimits fuer den Relay-Server (alles liegt im RAM, darum muss alles begrenzt sein).

Alle Werte lassen sich per Umgebungsvariable aendern (docker-compose.yml, Abschnitt environment).
"""
import asyncio
import os
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Container, Dict, List, Optional

MB = 1024 * 1024
TOR = "onion"  # so nennt calls.caller alles, was ueber Tor kommt


def _env_int(name: str, default: int) -> int:
    try:
        v = int(os.environ.get(name, default))
        return v if v > 0 else default
    except (TypeError, ValueError):
        return default


@dataclass
class Limits:
    # Eine Nachricht (Request-Body). Die App sendet hoechstens 40 MB Medien; verschluesselt und als Base64
    # kodiert sind das rund 72 MB. 80 MB lassen etwas Luft.
    max_message_bytes: int = 80 * MB
    # Alle anderen Anfragen (Registrieren, Abholen, Version) und unsignierte Anfragen im Modus enforce.
    max_small_bytes: int = 64 * 1024
    # Warteschlange pro Empfaenger.
    queue_max_messages: int = 500
    queue_max_bytes: int = 160 * MB
    # Alle Warteschlangen zusammen (haengt von deinem RAM ab).
    queue_total_bytes: int = 512 * MB
    # Zusaetzlich nur fuer grosse Nachrichten an Empfaenger, die gerade verbunden sind. Muss ueber max_message_bytes liegen.
    queue_transit_bytes: int = 160 * MB
    # Dazu so viele Nachrichten zusammen: Auch eine winzige belegt rund 1 KB.
    queue_total_messages: int = 100_000
    # Uploads, die gerade laufen, alle zusammen. Nur was ueber max_small_bytes hinausgeht, zaehlt.
    inflight_bytes: int = 256 * MB
    # Davon hoechstens so viel von einem Anschluss. Muss ueber max_message_bytes liegen.
    inflight_address_bytes: int = 96 * MB
    # Alles ueber Tor zusammen, denn dort ist nicht zu erkennen, was von wem kommt.
    inflight_tor_bytes: int = 160 * MB
    # So lange bleibt eine nicht abgeholte Nachricht im RAM.
    queue_ttl_seconds: int = 7 * 24 * 3600
    # Text, den ein Client ueber den WebSocket schicken darf (die App sendet dort nichts).
    ws_max_text: int = 4096

    @classmethod
    def from_env(cls) -> "Limits":
        d = cls()
        return cls(
            max_message_bytes=_env_int("AEROX_MAX_MESSAGE_BYTES", d.max_message_bytes),
            max_small_bytes=_env_int("AEROX_MAX_SMALL_BYTES", d.max_small_bytes),
            queue_max_messages=_env_int("AEROX_QUEUE_MAX_MESSAGES", d.queue_max_messages),
            queue_max_bytes=_env_int("AEROX_QUEUE_MAX_BYTES", d.queue_max_bytes),
            queue_total_bytes=_env_int("AEROX_QUEUE_TOTAL_BYTES", d.queue_total_bytes),
            queue_transit_bytes=_env_int("AEROX_QUEUE_TRANSIT_BYTES", d.queue_transit_bytes),
            queue_total_messages=_env_int("AEROX_QUEUE_TOTAL_MESSAGES", d.queue_total_messages),
            inflight_bytes=_env_int("AEROX_INFLIGHT_BYTES", d.inflight_bytes),
            inflight_address_bytes=_env_int("AEROX_INFLIGHT_ADDRESS_BYTES", d.inflight_address_bytes),
            inflight_tor_bytes=_env_int("AEROX_INFLIGHT_TOR_BYTES", d.inflight_tor_bytes),
            queue_ttl_seconds=_env_int("AEROX_QUEUE_TTL_SECONDS", d.queue_ttl_seconds),
            ws_max_text=_env_int("AEROX_WS_MAX_TEXT", d.ws_max_text),
        )


def msg_size(m: dict) -> int:
    return len(m.get("encryptedData") or "")


def prune_expired(queues: Dict[str, List[dict]], now_ms: int, ttl_seconds: int, only: Optional[str] = None) -> int:
    """Entfernt zu alte Nachrichten (und leere Warteschlangen). Gibt die Zahl entfernter Nachrichten zurueck."""
    cutoff = now_ms - ttl_seconds * 1000
    removed = 0
    for rid in ([only] if only is not None else list(queues.keys())):
        q = queues.get(rid)
        if q is None:
            continue
        kept = [m for m in q if m.get("timestamp", 0) >= cutoff]
        removed += len(q) - len(kept)
        if kept:
            queues[rid] = kept
        else:
            del queues[rid]
    return removed


class Mailboxes(dict):
    """Alle Warteschlangen. Fuehrt Groesse und Zahl mit, damit nicht jede Nachricht alles neu zusammenzaehlen muss.
    Nur ueber box[id] = liste, del, pop und clear aendern, eine Liste nie an Ort und Stelle."""

    def __init__(self):
        super().__init__()
        self.bytes = self.big = self.count = 0  # big: davon in grossen Nachrichten

    def _add(self, queue: List[dict], sign: int) -> None:
        for size in map(msg_size, queue):
            self.bytes += sign * size
            self.big += sign * size if size > SMALL_BYTES else 0
        self.count += sign * len(queue)

    def __setitem__(self, key, queue):
        self._add(self.get(key, []), -1)
        super().__setitem__(key, queue)
        self._add(queue, 1)

    def __delitem__(self, key):
        self._add(self.get(key, []), -1)
        super().__delitem__(key)

    def pop(self, key, default=None):
        if key not in self:
            return default
        queue = self[key]
        del self[key]
        return queue

    def clear(self):
        super().clear()
        self.bytes = self.big = self.count = 0


# Schluessel und IDs kann sich jeder beliebig viele ausdenken. Damit ein Fremder nicht mit ein paar grossen Nachrichten alles
# belegt, bleibt das letzte Viertel fuer Kleines frei (Text, Klingeln, Kontaktaufnahme), hoechstens so viel je Empfaenger.
# Davon ist das allerletzte Stueck, 1/16 von allem, fuer Empfaenger da, die gerade verbunden sind: Dort wartet eine Nachricht
# nur Sekunden. Ganz verhindern laesst sich das Fuellen nicht, es braucht so aber Tausende Anfragen statt sieben.
SMALL_BYTES = 64 * 1024

# Grosse Nachrichten an verbundene Empfaenger bekommen queue_transit_bytes dazu. Reicht auch das nicht, weichen dafuer andere
# grosse, die nur herumliegen: Der Empfaenger ist nicht verbunden oder hat sie nach FRESH_SECONDS noch nicht abgeholt.
# Nach STALE_SECONDS duerfen grosse fuer jede andere grosse weichen. Chat-Nachrichten gehen dabei nicht verloren: Die App des
# Absenders hebt sie auf, bis der Empfaenger sie bestaetigt, und sendet sie sonst mindestens alle 12 Stunden erneut.
# Kleines weicht nie, denn Bestaetigungen und Bearbeitungen sendet die App nur einmal.
FRESH_SECONDS = 3 * 60
STALE_SECONDS = 24 * 3600


def _totals(queues: Dict[str, List[dict]]):
    """(Bytes, davon in grossen Nachrichten, Zahl der Nachrichten)"""
    if isinstance(queues, Mailboxes):
        return queues.bytes, queues.big, queues.count
    sizes = [msg_size(m) for q in queues.values() for m in q]
    return sum(sizes), sum(s for s in sizes if s > SMALL_BYTES), len(sizes)


def admit_message(queues: Dict[str, List[dict]], recipient: str, size: int, lim: Limits,
                  waiting: Optional[List[dict]] = None, online: bool = False) -> Optional[str]:
    """None, wenn die Nachricht in die Warteschlange darf, sonst der Grund. [waiting]: was dort danach noch wartet, falls die
    neue eine alte ersetzt. [online]: Der Empfaenger ist gerade verbunden."""
    before = queues.get(recipient, [])
    q = before if waiting is None else waiting
    sizes = [msg_size(m) for m in q]
    if len(q) + 1 > lim.queue_max_messages or sum(sizes) + size > lim.queue_max_bytes:
        return "queue_full"
    total, big, count = _totals(queues)
    more_bytes, more_count = sum(sizes) + size - sum(msg_size(m) for m in before), len(q) + 1 - len(before)
    if more_bytes <= 0 and more_count <= 0:
        return None  # Ersetzt nur die eigene wartende Kopie und braucht keinen neuen Platz.
    if size > SMALL_BYTES and online:
        # Die Zahl der Nachrichten zaehlt hier nicht: Grosse gibt es nie so viele, dass es darauf ankaeme.
        return "server_full" if total + more_bytes > lim.queue_total_bytes + lim.queue_transit_bytes else None
    if size <= SMALL_BYTES:
        # Was Grosse ueber ihre drei Viertel hinaus belegen, geht Kleinem nicht ab.
        total -= max(0, big - lim.queue_total_bytes * 12 // 16)
    small = size + sum(s for s in sizes if s <= SMALL_BYTES) <= SMALL_BYTES
    share = 12 if not small else 16 if online else 15
    if (total + more_bytes) * 16 > lim.queue_total_bytes * share \
            or (count + more_count) * 16 > lim.queue_total_messages * (16 if online else 15):
        return "server_full"
    return None


def make_room(queues: Dict[str, List[dict]], recipient: str, size: int, lim: Limits, waiting: List[dict],
              connected: Container[str], now_ms: int) -> bool:
    """Nach "server_full": Laesst fuer eine grosse Nachricht andere grosse weichen, die groessten zuerst. False, wenn das nicht
    reicht, dann bleibt alles, wie es ist. [connected]: Empfaenger, die gerade verbunden sind."""
    online = recipient in connected
    total, _, count = _totals(queues)
    before = queues.get(recipient, [])
    if size <= SMALL_BYTES or (not online and (count + len(waiting) + 1 - len(before)) * 16 > lim.queue_total_messages * 15):
        return False
    room = lim.queue_total_bytes + lim.queue_transit_bytes if online else lim.queue_total_bytes * 12 // 16
    need = total + sum(map(msg_size, waiting)) + size - sum(map(msg_size, before)) - room
    idle = []
    for box, q in queues.items():
        if box == recipient:
            continue
        # Verbundene haben etwas Zeit zum Abholen, sonst koennte jeder sie mit eigenen IDs verdraengen.
        limit = STALE_SECONDS if not online else FRESH_SECONDS if box in connected else 0
        idle += [(msg_size(m), box, i) for i, m in enumerate(q)
                 if msg_size(m) > SMALL_BYTES and now_ms - m.get("timestamp", 0) >= limit * 1000]
    idle.sort(key=lambda x: x[0], reverse=True)
    drop: Dict[str, set] = {}
    for s, box, i in idle:
        if need <= 0:
            break
        need -= s
        drop.setdefault(box, set()).add(i)
    if need > 0:
        return False
    for box, gone in drop.items():
        left = [m for i, m in enumerate(queues[box]) if i not in gone]
        if left:
            queues[box] = left
        else:
            del queues[box]
    return True


# Kommt so lange nichts mehr oder dauert ein Upload insgesamt so lange, wird er abgebrochen. Sonst haelt er Speicher fest.
UPLOAD_IDLE_SECONDS = 60.0
UPLOAD_MAX_SECONDS = 30 * 60.0
# Ist kein Platz mehr, weicht der langsamste Upload, wenn er zuletzt fast stand. So langsam kaeme eine grosse Nachricht auch
# sonst nicht rechtzeitig an. Schnellere weichen nie, sonst koennte ein Fremder damit die Uploads anderer abbrechen.
SLOW_BYTES_PER_SECOND = 48 * 1024
SPEED_SECONDS = 30.0


class _Upload:
    __slots__ = ("address", "held", "marks", "timer", "evicted")

    def __init__(self, address):
        self.address = address
        self.held = 0
        self.marks = deque([(time.monotonic(), 0)])  # (Zeit, bis dahin empfangen), reicht etwas weiter zurueck als SPEED_SECONDS
        self.timer: Optional[asyncio.Timeout] = None
        self.evicted = False

    def note(self, received: int) -> None:
        now = time.monotonic()
        if now - self.marks[-1][0] >= SPEED_SECONDS / 30:
            self.marks.append((now, received))
        else:
            self.marks[-1] = (self.marks[-1][0], received) if len(self.marks) > 1 else self.marks[-1]
        while len(self.marks) > 1 and self.marks[1][0] <= now - SPEED_SECONDS:
            self.marks.popleft()

    def speed(self) -> Optional[float]:
        """Bytes je Sekunde in der letzten Zeit. None: laeuft noch nicht lange genug."""
        since = time.monotonic() - SPEED_SECONDS
        if self.marks[0][0] > since:
            return None
        return (self.marks[-1][1] - next(b for t, b in reversed(self.marks) if t <= since)) / SPEED_SECONDS

    def evict(self) -> None:
        self.evicted = True
        if self.timer is not None and not self.timer.expired():
            self.timer.reschedule(asyncio.get_running_loop().time())  # wartet gerade auf Daten: jetzt aufwachen


class BodyLimitMiddleware:
    """Lehnt zu grosse Request-Bodies ab, bevor sie komplett im RAM liegen (Content-Length und gezaehlte Bytes), und begrenzt,
    was alle laufenden Uploads zusammen belegen und die eines Anschlusses. Kleine Anfragen sind davon nie betroffen."""

    def __init__(self, app, limit_for, limits_now, address_of=lambda scope: None):
        self.app = app
        self.limit_for = limit_for
        self.limits_now = limits_now
        self.address_of = address_of
        self.inflight = 0
        self.per_address: Counter = Counter()
        self.running: set = set()

    def _grow(self, up: _Upload, more: int, limits: Limits) -> bool:
        """Belegt [more] Bytes. False, wenn der Platz fehlt und auch keine stehenden Uploads dafuer weichen koennen."""
        own = limits.inflight_tor_bytes if up.address == TOR else limits.inflight_address_bytes
        need_here = self.per_address[up.address] + more - own
        need = self.inflight + more - limits.inflight_bytes
        out: List[_Upload] = []
        if need_here > 0 or need > 0:
            speeds = [(u.speed(), u) for u in self.running if u is not up and u.held]
            slow = [u for v, u in sorted((x for x in speeds if x[0] is not None and x[0] < SLOW_BYTES_PER_SECOND), key=lambda x: x[0])]
            for u in [u for u in slow if u.address == up.address] + [u for u in slow if u.address != up.address]:
                if need_here > 0 and u.address == up.address or need_here <= 0 < need:
                    out.append(u)
                    need -= u.held
                    need_here -= u.held if u.address == up.address else 0
            if need_here > 0 or need > 0:
                return False
        for u in out:
            self._release(u)
            u.evict()
        up.held += more
        self.inflight += more
        self.per_address[up.address] += more
        return True

    def _release(self, up: _Upload) -> None:
        self.running.discard(up)
        self.inflight -= up.held
        self.per_address[up.address] -= up.held
        if self.per_address[up.address] <= 0:
            del self.per_address[up.address]
        up.held = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit, limits, address = self.limit_for(scope), self.limits_now(), self.address_of(scope)
        for k, v in scope.get("headers") or []:
            if k == b"content-length":
                try:
                    if int(v) > limit:
                        await self._reject(send, 413, "too_large")
                        return
                except ValueError:
                    pass
                break

        received = 0
        up = _Upload(address)
        self.running.add(up)
        refused = None  # (Status, Grund)
        complete = False
        end = time.monotonic() + UPLOAD_MAX_SECONDS

        async def send_wrapper(message):
            if refused:
                # Die App hat das Abbrechen als Fehler (400) gemeldet: durch den richtigen Grund ersetzen.
                if message["type"] == "http.response.start":
                    await self._reject(send, *refused)
                return
            await send(message)

        async def receive_wrapper():
            nonlocal received, refused, complete
            if refused:
                return {"type": "http.disconnect"}
            if complete:
                return await receive()
            try:
                if not up.evicted:
                    async with asyncio.timeout(max(0.0, min(UPLOAD_IDLE_SECONDS, end - time.monotonic()))) as up.timer:
                        message = await receive()
            except TimeoutError:
                if not up.evicted:
                    refused = (408, "timeout")
                    return {"type": "http.disconnect"}
            finally:
                up.timer = None
            if up.evicted:
                refused = (503, "server_full")
                return {"type": "http.disconnect"}
            if message["type"] != "http.request":
                return message
            complete = not message.get("more_body", False)
            received += len(message.get("body") or b"")
            if received > limit:
                refused = (413, "too_large")
            else:
                up.note(received)
                more = max(0, received - limits.max_small_bytes) - up.held
                if more and not self._grow(up, more, limits):
                    refused = (503, "server_full")
            if complete:
                self.running.discard(up)  # ganz da: darf nicht mehr weichen
            return {"type": "http.disconnect"} if refused else message

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        finally:
            self._release(up)

    @staticmethod
    async def _reject(send, status: int, detail: str):
        body = b'{"detail":"' + detail.encode() + b'"}'
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
