"""Zustellausweis (Protokoll v1): Nachrichten annehmen, ohne zu erfahren, wer sie schickt.

Der Empfaenger unterschreibt mit seiner Aerox-Identitaet "Wer das hier vorzeigt, darf mir Nachrichten schicken" und gibt den
Ausweis verschluesselt an seine Kontakte. Alle Kontakte haben denselben, er verraet also nicht, wer ihn benutzt.
Der Server prueft nur die Unterschrift und braucht dafuer kein Verzeichnis.

Kopfzeile X-Aerox-Pass:  1.<oeffentlicher Schluessel, Base64 DER>.<Ausstellzeit in ms>.<Signatur, Base64 DER>
Signierter Text:         AEROX-PASS-v1 \n <Aerox ID> \n <Ausstellzeit in ms>

Der Ausweis enthaelt den ganzen Schluessel des Empfaengers. Zugestellt wird deshalb immer an dessen lange ID, auch wenn der
Absender (App bis 2.5.0) noch die kurze nennt. Unterschrieben ist weiterhin die kurze, die Unterschrift selbst haengt am ganzen Schluessel.

Entfernt jemand einen Kontakt, gibt er einen neuen Ausweis aus und nennt dem Server beim Abholen den aeltesten noch gueltigen
(passMin in der signierten Anfrage). Das liegt nur im RAM und kommt nach einem Neustart mit der naechsten Abfrage wieder.

Einladung (ab 2.2.0): steht im QR-Code und erlaubt nur die Kontaktaufnahme, also wenige kleine Nachrichten.
Kopfzeile X-Aerox-Pass:  2.<oeffentlicher Schluessel, Base64 DER>.<Ausstellzeit in ms>.<Signatur, Base64 DER>
Signierter Text:         AEROX-INVITE-v1 \n <Aerox ID> \n <Ausstellzeit in ms>
Gesperrt wird sie genauso, mit inviteMin.
"""
import base64
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from auth import aerox_id, full_id

HEADER = "x-aerox-pass"
# Die App benutzt einen Ausweis hoechstens 45 Tage, ein Tag Luft fuer falsch gehende Uhren.
VALID_MS = 46 * 24 * 3600 * 1000
# Einladungen: in der App 30 Tage.
INVITE_VALID_MS = 31 * 24 * 3600 * 1000
# Alle Nachrichten der Kontaktaufnahme sind gleich gross (rund 11 KB).
INVITE_MAX_BYTES = 16 * 1024
# So viele duerfen je Empfaenger gleichzeitig warten.
INVITE_MAX_WAITING = 50
PASS, INVITE = "1", "2"
_KINDS = {PASS: ("AEROX-PASS-v1", VALID_MS), INVITE: ("AEROX-INVITE-v1", INVITE_VALID_MS)}
FUTURE_MS = 15 * 60 * 1000
MAX_HEADER = 1024
MAX_MINIMA = 100_000
_NUMBER = re.compile(r"^[0-9]{1,15}$")


@dataclass
class Allowed:
    short: str
    full: str
    kind: str  # PASS oder INVITE


class PassChecker:
    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.minima: "OrderedDict[str, int]" = OrderedDict()
        self.invite_minima: "OrderedDict[str, int]" = OrderedDict()
        self._lock = threading.Lock()

    def set_minimum(self, full: str, value: Optional[str], kind: str = PASS) -> None:
        """Ausweise der langen ID [full], die vor diesem Zeitpunkt ausgestellt wurden, gelten nicht mehr. Nur aufrufen, wenn die ID
        geprueft ist. Der Wert steigt nur."""
        if value is None or not _NUMBER.match(value):
            return
        # Nie weiter als bis jetzt: Sonst sperrt eine falsch gehende Uhr alle kuenftigen Ausweise aus.
        ms = min(int(value), int(self.clock() * 1000) + FUTURE_MS)
        minima = self._minima(kind)
        with self._lock:
            if ms <= minima.get(full, 0):
                return
            minima[full] = ms
            minima.move_to_end(full)
            while len(minima) > MAX_MINIMA:
                minima.popitem(last=False)

    def _minima(self, kind: str) -> "OrderedDict[str, int]":
        return self.invite_minima if kind == INVITE else self.minima

    def check(self, header: Optional[str]) -> Optional[Allowed]:
        """An wen damit gesendet werden darf, oder None."""
        if not header or len(header) > MAX_HEADER:
            return None
        try:
            version, pub_b64, created, sig_b64 = header.split(".")
            if version not in _KINDS or not _NUMBER.match(created):
                return None
            label, valid_ms = _KINDS[version]
            pub = base64.b64decode(pub_b64, validate=True)
            sig = base64.b64decode(sig_b64, validate=True)
            now = int(self.clock() * 1000)
            ms = int(created)
            if ms > now + FUTURE_MS or now - ms > valid_ms:
                return None
            short, full = aerox_id(pub), full_id(pub)
            if ms < self._minima(version).get(full, 0):
                return None
            key = serialization.load_der_public_key(pub)
            if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
                return None
            key.verify(sig, f"{label}\n{short}\n{created}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
            return Allowed(short, full, version)
        except Exception:
            return None
