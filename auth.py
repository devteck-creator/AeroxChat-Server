"""Signatur-Anmeldung fuer den AeroxChat-Relay (Protokoll v1, siehe docs/server-auth-spec.md der App).

Jede Anfrage traegt X-Aerox-* Header. Die Aerox ID ist AER- + die ersten 14 Byte von SHA-256 des
oeffentlichen Schluessels (DER/X.509) + 2 Byte Pruefziffern. Bis Version 2.5.0 melden sich Apps mit der
kurzen Form an, den ersten 6 Byte (siehe docs/long-id.md der App). Das ist unbedenklich: Der ganze Schluessel
steht in der Anfrage, und nur aus ihm ergibt sich das Postfach. Der Server prueft Hash und ECDSA-Signatur,
kennt kein Passwort und merkt sich keinen Schluessel. Es werden keine IDs oder Inhalte protokolliert, nur Zaehler.

Modus ueber Umgebungsvariable AEROX_AUTH_MODE:
  enforce (Standard): lehnt fehlende oder ungueltige Signaturen ab (401). Gilt auch bei einem Tippfehler
  observe:            prueft und zaehlt, lehnt aber nichts ab. Nur fuer Tests, nie im Betrieb
"""
import base64
import hashlib
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Mapping, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SKEW_MS = 5 * 60 * 1000
NONCE_TTL_S = 10 * 60
# Ist die Liste voll, faellt die aelteste Nummer heraus. Frueher wurde dann jede Anmeldung abgelehnt, und jeder konnte das ausloesen.
# Bei einer solchen Flut ist der Schutz vor Wiederholung kuerzer, und den braucht es nur, falls jemand TLS mitlesen kann.
MAX_NONCES = 300_000
NONCE_PATTERN = re.compile(r"^[0-9a-f]{32}$")
FULL_PATTERN = re.compile(r"^AER(-[0-9A-F]{4}){8}\Z")


def aerox_id(pub_der: bytes) -> str:
    h = hashlib.sha256(pub_der).digest()[:6].hex().upper()
    return f"AER-{h[0:4]}-{h[4:8]}-{h[8:12]}"


def full_id(pub_der: bytes) -> str:
    """Lange Form. Sie ist die eigentliche Adresse: Ein zweiter Schluessel dazu laesst sich nicht finden."""
    d = hashlib.sha256(pub_der).digest()[:14]
    h = (d + _check_digits(d)).hex().upper()
    return "AER-" + "-".join(h[i:i + 4] for i in range(0, 32, 4))


def _check_digits(d: bytes) -> bytes:
    return hashlib.sha256(b"AEROX-ID-v2\n" + d).digest()[:2]


def is_full(id_: str) -> bool:
    """Lange Form mit richtigen Pruefziffern."""
    if not FULL_PATTERN.match(id_):
        return False
    b = bytes.fromhex(id_[4:].replace("-", ""))
    return _check_digits(b[:14]) == b[14:]


def short_form(id_: str) -> str:
    """Die kurze Form ist der Anfang der langen."""
    return id_[:18]


@dataclass
class AuthResult:
    ok: bool
    reason: str = ""  # missing | invalid | replay
    short: str = ""
    full: str = ""

    def may_use(self, claimed_id: str) -> bool:
        return self.ok and claimed_id in (self.full, self.short)


class Authenticator:
    def __init__(self, mode: str = "enforce", public_host: str = "trivor.devteck.de",
                 clock: Callable[[], float] = time.time):
        self.mode = "observe" if mode.strip().lower() == "observe" else "enforce"
        self.public_host = public_host.lower()
        self.clock = clock
        self.nonces: Dict[str, float] = {}
        self.counters = {"valid": 0, "missing": 0, "invalid": 0, "replay": 0, "mismatch": 0}
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "Authenticator":
        return cls(os.environ.get("AEROX_AUTH_MODE", "enforce"),
                   os.environ.get("AEROX_PUBLIC_HOST", "trivor.devteck.de"))

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    def _prune(self, now: float) -> None:
        # Die aelteste steht vorn. Meist faellt hier hoechstens eine heraus, nie wird die ganze Liste durchsucht.
        while self.nonces:
            oldest = next(iter(self.nonces))
            if self.nonces[oldest] > now and len(self.nonces) < MAX_NONCES:
                return
            del self.nonces[oldest]

    def verify(self, method: str, path: str, query: str, headers: Mapping[str, str], body: bytes) -> AuthResult:
        h = {k.lower(): v for k, v in headers.items()}
        needed = ("x-aerox-sig-version", "x-aerox-id", "x-aerox-pub", "x-aerox-ts", "x-aerox-nonce", "x-aerox-sig")
        if any(k not in h for k in needed):
            return AuthResult(False, "missing")
        try:
            if h["x-aerox-sig-version"] != "1":
                return AuthResult(False, "invalid")
            id_ = h["x-aerox-id"]
            nonce = h["x-aerox-nonce"]
            ts = int(h["x-aerox-ts"])
            if not NONCE_PATTERN.match(nonce):
                return AuthResult(False, "invalid")
            now = self.clock()
            if abs(now * 1000 - ts) > SKEW_MS:
                return AuthResult(False, "invalid")
            pub_der = base64.b64decode(h["x-aerox-pub"], validate=True)
            sig = base64.b64decode(h["x-aerox-sig"], validate=True)
            short, full = aerox_id(pub_der), full_id(pub_der)
            if id_ not in (short, full):
                return AuthResult(False, "invalid")
            key = serialization.load_der_public_key(pub_der)
            if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
                return AuthResult(False, "invalid")
            canonical = "\n".join([
                "AEROX-SIG-v1", method.upper(), self.public_host, path, query or "",
                str(ts), nonce, hashlib.sha256(body).hexdigest(), id_,
            ])
            key.verify(sig, canonical.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        except Exception:
            return AuthResult(False, "invalid")

        with self._lock:
            if self.nonces.get(nonce, 0) > now:
                return AuthResult(False, "replay")
            self.nonces.pop(nonce, None)
            self._prune(now)
            self.nonces[nonce] = now + NONCE_TTL_S
        return AuthResult(True, "", short, full)

    def count(self, key: str) -> None:
        with self._lock:
            self.counters[key] = self.counters.get(key, 0) + 1

    def stats(self) -> dict:
        with self._lock:
            return {"mode": self.mode, **self.counters}
