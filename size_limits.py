"""Groessenlimits fuer den Relay-Server (alles liegt im RAM, darum muss alles begrenzt sein).

Alle Werte lassen sich per Umgebungsvariable aendern (docker-compose.yml, Abschnitt environment).
"""
import asyncio
import os
import time
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional

MB = 1024 * 1024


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
    # Dazu so viele Nachrichten zusammen: Auch eine winzige belegt rund 1 KB.
    queue_total_messages: int = 100_000
    # Uploads, die gerade laufen, alle zusammen. Nur was ueber max_small_bytes hinausgeht, zaehlt.
    inflight_bytes: int = 256 * MB
    # Davon hoechstens so viel von einem Anschluss. Alles ueber Tor zaehlt zusammen als einer. Muss ueber max_message_bytes liegen.
    inflight_address_bytes: int = 96 * MB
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
            queue_total_messages=_env_int("AEROX_QUEUE_TOTAL_MESSAGES", d.queue_total_messages),
            inflight_bytes=_env_int("AEROX_INFLIGHT_BYTES", d.inflight_bytes),
            inflight_address_bytes=_env_int("AEROX_INFLIGHT_ADDRESS_BYTES", d.inflight_address_bytes),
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
        self.bytes = self.count = 0

    def _add(self, queue: List[dict], sign: int) -> None:
        self.bytes += sign * sum(msg_size(m) for m in queue)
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
        self.bytes = self.count = 0


# Schluessel und IDs kann sich jeder beliebig viele ausdenken. Damit ein Fremder nicht mit ein paar grossen Nachrichten alles
# belegt, bleibt das letzte Viertel fuer Kleines frei (Text, Klingeln, Kontaktaufnahme), hoechstens so viel je Empfaenger.
# Davon ist das allerletzte Stueck, 1/16 von allem, fuer Empfaenger da, die gerade verbunden sind: Dort wartet eine Nachricht
# nur Sekunden. Ganz verhindern laesst sich das Fuellen nicht, es braucht so aber Tausende Anfragen statt sieben.
SMALL_BYTES = 64 * 1024


def admit_message(queues: Dict[str, List[dict]], recipient: str, size: int, lim: Limits,
                  waiting: Optional[List[dict]] = None, online: bool = False) -> Optional[str]:
    """None, wenn die Nachricht in die Warteschlange darf, sonst der Grund. [waiting]: was dort danach noch wartet, falls die
    neue eine alte ersetzt. [online]: Der Empfaenger ist gerade verbunden."""
    before = queues.get(recipient, [])
    q = before if waiting is None else waiting
    sizes = [msg_size(m) for m in q]
    if len(q) + 1 > lim.queue_max_messages or sum(sizes) + size > lim.queue_max_bytes:
        return "queue_full"
    if isinstance(queues, Mailboxes):
        total, count = queues.bytes, queues.count
    else:
        total, count = sum(msg_size(m) for qq in queues.values() for m in qq), sum(len(qq) for qq in queues.values())
    more_bytes, more_count = sum(sizes) + size - sum(msg_size(m) for m in before), len(q) + 1 - len(before)
    if more_bytes <= 0 and more_count <= 0:
        return None  # Ersetzt nur die eigene wartende Kopie und braucht keinen neuen Platz.
    small = size + sum(s for s in sizes if s <= SMALL_BYTES) <= SMALL_BYTES
    share = 12 if not small else 16 if online else 15
    if (total + more_bytes) * 16 > lim.queue_total_bytes * share \
            or (count + more_count) * 16 > lim.queue_total_messages * (16 if online else 15):
        return "server_full"
    return None


# Kommt so lange nichts mehr oder dauert ein Upload insgesamt so lange, wird er abgebrochen. Sonst haelt er Speicher fest.
UPLOAD_IDLE_SECONDS = 60.0
UPLOAD_MAX_SECONDS = 30 * 60.0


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

        received = held = 0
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
            nonlocal received, held, refused, complete
            if refused:
                return {"type": "http.disconnect"}
            if complete:
                return await receive()
            try:
                message = await asyncio.wait_for(receive(), max(0.0, min(UPLOAD_IDLE_SECONDS, end - time.monotonic())))
            except asyncio.TimeoutError:
                refused = (408, "timeout")
                return {"type": "http.disconnect"}
            if message["type"] != "http.request":
                return message
            complete = not message.get("more_body", False)
            received += len(message.get("body") or b"")
            if received > limit:
                refused = (413, "too_large")
            else:
                more = max(0, received - limits.max_small_bytes) - held
                if more and (self.inflight + more > limits.inflight_bytes
                             or self.per_address[address] + more > limits.inflight_address_bytes):
                    refused = (503, "server_full")
                elif more:
                    held += more
                    self.inflight += more
                    self.per_address[address] += more
            return {"type": "http.disconnect"} if refused else message

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        finally:
            self.inflight -= held
            self.per_address[address] -= held
            if self.per_address[address] <= 0:
                del self.per_address[address]

    @staticmethod
    async def _reject(send, status: int, detail: str):
        body = b'{"detail":"' + detail.encode() + b'"}'
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
