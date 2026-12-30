"""Sofortige Empfangsbestaetigung (ab App 2.14.0).

Nach dem Senden fragt der Absender ueber dieselbe anonyme Verbindung, ob die Nachricht angekommen ist. Sobald das Handy des
Empfaengers sie gespeichert hat, schickt es ueber seine angemeldete Verbindung einen Nachweis, und der Server reicht ihn an die
wartende Verbindung weiter.

Der Server erfaehrt dabei nicht, wer gesendet hat: Wann der Empfaenger etwas bekommt, weiss er ohnehin. Den Nachweis kann er nicht
pruefen und nicht faelschen, das kann nur der Absender. Alles liegt nur im RAM und verfaellt nach wenigen Minuten.
"""
import asyncio
import json
import re
import time
from collections import Counter, OrderedDict
from typing import Optional

KEEP_SECONDS = 180.0
WAIT_SECONDS = 45.0
MAX_ITEMS = 20_000
MAX_PER_BOX = 200
MAX_WAITING = 2_000        # wartende Verbindungen zusammen
MAX_WAITING_PER_ITEM = 2   # die zweite nur, falls die erste abgerissen ist
_ID = re.compile(r"[0-9a-f]{32}")
_PROOF = re.compile(r"[0-9a-f]{32}")


class Busy(Exception):
    pass


class _Item:
    __slots__ = ("box", "until", "proof", "event", "waiting")

    def __init__(self, box: str, until: float):
        self.box, self.until = box, until
        self.proof: Optional[str] = None
        self.event = asyncio.Event()
        self.waiting = 0


class Arrivals:
    def __init__(self, now=time.monotonic):
        self.now = now
        self.items: "OrderedDict[str, _Item]" = OrderedDict()  # aelteste zuerst
        self.per_box: Counter = Counter()
        self.waiting = 0

    def _drop(self, message_id: str) -> None:
        item = self.items.pop(message_id)
        self.per_box[item.box] -= 1
        if self.per_box[item.box] <= 0:
            del self.per_box[item.box]
        item.event.set()

    def _prune(self) -> None:
        now = self.now()
        while self.items and next(iter(self.items.values())).until <= now:
            self._drop(next(iter(self.items)))

    def expect(self, message_id: str, box: str) -> None:
        """Eine Nachricht an [box] ist angenommen. Schickt der Absender sie noch einmal, gilt ein frueherer Nachweis weiter."""
        self._prune()
        if message_id in self.items or self.per_box[box] >= MAX_PER_BOX or len(self.items) >= MAX_ITEMS:
            return
        self.items[message_id] = _Item(box, self.now() + KEEP_SECONDS)
        self.per_box[box] += 1

    def report(self, box: str, text: str) -> None:
        """Mitteilung vom Handy des Empfaengers: {"got": [Nummer, Nachweis]}. Alles andere wird ignoriert."""
        if len(text) > 256:
            return
        try:
            got = json.loads(text)["got"]
            message_id, proof = got
            if not _ID.fullmatch(message_id) or not _PROOF.fullmatch(proof):
                return
        except (ValueError, KeyError, TypeError, RecursionError):
            return
        self._prune()
        item = self.items.get(message_id)
        # Nur der Empfaenger selbst, und nur einmal.
        if item is not None and item.box == box and item.proof is None:
            item.proof = proof
            item.event.set()

    async def wait(self, message_id: str) -> Optional[str]:
        """Der Nachweis, oder None nach Ablauf der Zeit. KeyError: Nummer unbekannt. Busy: zu viele warten schon."""
        self._prune()
        item = self.items[message_id]
        if item.proof is None:
            if self.waiting >= MAX_WAITING or item.waiting >= MAX_WAITING_PER_ITEM:
                raise Busy()
            self.waiting += 1
            item.waiting += 1
            try:
                await asyncio.wait_for(item.event.wait(), WAIT_SECONDS)
            except asyncio.TimeoutError:
                pass
            finally:
                self.waiting -= 1
                item.waiting -= 1
        return item.proof
