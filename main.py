import asyncio
import hmac
import json
import os
import secrets
import time
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from size_limits import BodyLimitMiddleware, Limits, Mailboxes, admit_message, make_room, prune_expired

from arrivals import Arrivals, Busy
from calls import CallRelay, caller
from auth import Authenticator, AuthResult, is_full, short_form
from passes import HEADER as PASS_HEADER, INVITE, INVITE_MAX_BYTES, INVITE_MAX_WAITING, PASS, PassChecker

# Keine oeffentliche Beschreibung der Schnittstelle (/docs, /redoc, /openapi.json).
app = FastAPI(title="AeroxChat Relay", docs_url=None, redoc_url=None, openapi_url=None)

# Anmeldung per Signatur. Nur mit AEROX_AUTH_MODE=observe wird nichts abgelehnt, siehe auth.py.
auth = Authenticator.from_env()

# Zustellausweise: Nachrichten ohne Absenderangabe, siehe passes.py
passes = PassChecker()

# Anrufe ueber den Server, siehe calls.py
call_relay = CallRelay()

# Sofortige Empfangsbestaetigung, siehe arrivals.py
arrivals = Arrivals()

# Groessenlimits (Werte per Umgebungsvariable aenderbar, siehe size_limits.py)
limits = Limits.from_env()
_last_prune = 0.0


def _body_limit(scope) -> int:
    """Nachrichten duerfen gross sein, alles andere nicht. Im Modus enforce nur mit Signatur-Kopfzeile."""
    if scope.get("method") == "POST" and scope.get("path") == "/api/v1/messages":
        signed = any(k == b"x-aerox-sig" for k, _ in (scope.get("headers") or []))
        if signed or not auth.enforcing:
            return limits.max_message_bytes
    if scope.get("method") == "POST" and scope.get("path") == "/api/v1/deliver":
        # Ohne gueltigen Ausweis wird gar nicht erst viel eingelesen.
        header = next((v.decode("latin-1") for k, v in (scope.get("headers") or []) if k == PASS_HEADER.encode()), None)
        allowed = passes.check(header)
        if allowed and allowed.kind == PASS:
            return limits.max_message_bytes
    return limits.max_small_bytes


app.add_middleware(BodyLimitMiddleware, limit_for=_body_limit, limits_now=lambda: limits, address_of=caller)


def _raw_path(scope) -> str:
    raw = scope.get("raw_path")
    # Manche Server/Testclients liefern den Query-Teil in raw_path mit: abschneiden.
    return raw.decode("latin-1").split("?", 1)[0] if raw else scope["path"]


def _query(scope) -> str:
    return scope.get("query_string", b"").decode("latin-1")


async def authenticate(request: Request) -> Optional[AuthResult]:
    """Wer die Anfrage unterschrieben hat, oder None (nur im Modus observe)."""
    body = await request.body()
    res = auth.verify(request.method, _raw_path(request.scope), _query(request.scope), request.headers, body)
    if res.ok:
        auth.count("valid")
        return res
    auth.count(res.reason)
    if auth.enforcing:
        raise HTTPException(status_code=401, detail="unauthorized")
    return None


def bind(who: Optional[AuthResult], claimed_id: str) -> None:
    """Die ID im Pfad/Body muss dem angemeldeten Schluessel gehoeren, kurz oder lang."""
    if who is None:
        return  # nur observe: nicht angemeldet
    if not who.may_use(claimed_id):
        auth.count("mismatch")
        if auth.enforcing:
            raise HTTPException(status_code=403, detail="forbidden")


def for_reader(message: dict, address: str) -> dict:
    """Wer sich noch mit der kurzen ID anmeldet (App bis 2.5.0), kennt auch Absender nur kurz."""
    return message if is_full(address) else {**message, "senderId": short_form(message["senderId"])}


PUSH_TIMEOUT_SECONDS = 5.0

# Abholen in Portionen (ab App 2.8.1): Reisst eine Uebertragung ab, ist nur diese Portion zu wiederholen.
PORTION_BYTES = 1024 * 1024
PORTION_MESSAGES = 50


# RAM-Speicher fuer aktive WebSocket-Verbindungen und Offline-Warteschlangen
class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, WebSocket] = {}

    async def connect(self, trivor_id: str, websocket: WebSocket, address: str):
        """[address]: die ID, mit der sich die App angemeldet hat, kurz oder lang."""
        await websocket.accept()
        websocket.state.address = address
        self.active_connections[trivor_id] = websocket

    def disconnect(self, trivor_id: str, websocket: WebSocket):
        # Nach einem Netzwechsel laeuft die alte Verbindung oft erst ab, wenn die neue schon steht. Nur die eigene austragen.
        if self.active_connections.get(trivor_id) is websocket:
            del self.active_connections[trivor_id]

    async def send_personal_message(self, message: dict, trivor_id: str):
        websocket = self.active_connections.get(trivor_id)
        if websocket is None:
            return
        try:
            # Ist das Handy ploetzlich ohne Netz, darf der Absender nicht auf den Ablauf der Verbindung warten.
            await asyncio.wait_for(websocket.send_text(json.dumps(for_reader(message, websocket.state.address))), PUSH_TIMEOUT_SECONDS)
        except Exception:
            pass


manager = ConnectionManager()
offline_messages: Dict[str, List[dict]] = Mailboxes()


class VersionResponse(BaseModel):
    latestVersionCode: int
    latestVersionName: str
    updateUrl: str
    forceUpdate: bool


class RegisterRequest(BaseModel):
    trivorId: str = Field(max_length=64)
    publicKey: str = Field(max_length=4096)
    name: str = Field(max_length=256)


class MessageRequest(BaseModel):
    recipientId: str = Field(max_length=64)
    senderId: str = Field(max_length=64)
    encryptedData: str
    msgType: Optional[str] = Field(default="text", max_length=32)
    messageId: Optional[str] = None
    durationMs: Optional[int] = 0


class DeliverRequest(BaseModel):
    recipientId: str = Field(max_length=64)
    encryptedData: str
    messageId: str = Field(pattern=r"^[0-9a-f]{32}$")


class ArrivedRequest(BaseModel):
    messageId: str = Field(pattern=r"^[0-9a-f]{32}$")


@app.get("/api/v1/version", response_model=VersionResponse)
def get_latest_version():
    return {
        "latestVersionCode": 48,
        "latestVersionName": "2.14.1",
        "updateUrl": "https://devteck.de",
        "forceUpdate": True
    }


@app.get("/api/v1/_auth_stats")
def auth_stats(request: Request):
    # Nur mit Admin-Token (Umgebungsvariable AEROX_ADMIN_TOKEN). Ohne Token ist der Endpunkt aus.
    token = os.environ.get("AEROX_ADMIN_TOKEN", "")
    given = request.headers.get("x-admin-token", "")
    if not token or not hmac.compare_digest(token, given):
        raise HTTPException(status_code=404, detail="Not Found")
    return auth.stats()


@app.post("/api/v1/auth/register")
async def register_user(data: RegisterRequest, request: Request):
    bind(await authenticate(request), data.trivorId)
    # Absichtlich wird nichts gespeichert: zum Weiterleiten braucht der Server weder Name noch Schluessel.
    return {"status": "success", "message": "User registered successfully"}


@app.post("/api/v1/messages")
async def send_message(msg: MessageRequest, request: Request):
    who = await authenticate(request)
    bind(who, msg.senderId)
    # Zu einer kurzen ID laesst sich ein zweiter Schluessel finden, sie ist deshalb keine Adresse mehr.
    if not is_full(msg.recipientId):
        raise HTTPException(status_code=410, detail="short_address")

    message_payload = {
        "senderId": who.full if who is not None and who.may_use(msg.senderId) else msg.senderId,
        "encryptedData": msg.encryptedData,
        "msgType": msg.msgType,
        "timestamp": int(time.time() * 1000),
        "messageId": (msg.messageId or "")[:64],
        "durationMs": max(0, min(int(msg.durationMs or 0), 3_600_000)),
    }
    await enqueue(msg.recipientId, message_payload)
    return {"status": "success"}


@app.post("/api/v1/deliver")
async def deliver_message(msg: DeliverRequest, request: Request):
    """Nachricht ohne Absenderangabe. Statt einer Anmeldung zeigt der Absender den Ausweis des Empfaengers vor, bei der
    Kontaktaufnahme dessen Einladung."""
    allowed = passes.check(request.headers.get(PASS_HEADER))
    if allowed is None or msg.recipientId not in (allowed.short, allowed.full):
        raise HTTPException(status_code=403, detail="pass_rejected")
    if not msg.encryptedData.startswith("AX6."):
        raise HTTPException(status_code=422, detail="format")
    payload = {
        "senderId": "",
        "encryptedData": msg.encryptedData,
        "msgType": "text",
        "timestamp": int(time.time() * 1000),
        "messageId": msg.messageId,
        "durationMs": 0,
    }
    if allowed.kind == INVITE:
        # Wer nur den QR-Code hat, soll weder das Postfach fuellen noch wartende Nachrichten verdraengen koennen.
        if len(msg.encryptedData) > INVITE_MAX_BYTES:
            raise HTTPException(status_code=413, detail="too_large")
        payload["invite"] = True
        prune_expired(offline_messages, payload["timestamp"], limits.queue_ttl_seconds, only=allowed.full)
        queued = offline_messages.get(allowed.full, [])
        if any(m["messageId"] == msg.messageId and not m.get("invite") for m in queued):
            raise HTTPException(status_code=422, detail="format")
        if sum(1 for m in queued if m.get("invite") and m["messageId"] != msg.messageId) >= INVITE_MAX_WAITING:
            raise HTTPException(status_code=429, detail="queue_full")
    else:
        # Vor dem Zustellen, sonst waere der Empfaenger schneller. Nie bei Einladungen: Fremde sollen nicht erfahren, ob er da ist.
        arrivals.expect(msg.messageId, allowed.full)
    await enqueue(allowed.full, payload)
    return {"status": "success"}


@app.post("/api/v1/arrived")
async def wait_arrived(msg: ArrivedRequest):
    """Wartet, bis der Empfaenger die Nachricht gespeichert hat. Ohne Anmeldung: Die Nummer kennt nur, wer sie gesendet hat."""
    try:
        return {"proof": await arrivals.wait(msg.messageId)}
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown")
    except Busy:
        raise HTTPException(status_code=429, detail="busy")


def portion(queue: List[dict], small: bool) -> List[dict]:
    """Zuerst alles Kleine, der Reihe nach. Grosse Nachrichten einzeln und erst, wenn nichts Kleines mehr wartet,
    damit sie bei schlechter Verbindung nichts aufhalten. [small]: Grosse gerade gar nicht."""
    out, total = [], 0
    for m in queue:
        size = len(m["encryptedData"])
        if size > PORTION_BYTES:
            continue
        if total + size > PORTION_BYTES or len(out) >= PORTION_MESSAGES:
            break
        out.append(m)
        total += size
    return out if out or small else queue[:1]


async def enqueue(recipient_id: str, message_payload: dict) -> None:
    """Stellt sofort zu und haelt die Nachricht zum Abholen bereit. Wirft 429 oder 503, wenn kein Platz ist."""
    # Platz pruefen, bevor irgendetwas zugestellt wird: ist die Warteschlange voll, wird die Nachricht ganz abgelehnt
    # und die App versucht es spaeter erneut.
    global _last_prune
    now = time.time()
    prune_expired(offline_messages, int(now * 1000), limits.queue_ttl_seconds, only=recipient_id)
    if now - _last_prune > 60:
        _last_prune = now
        prune_expired(offline_messages, int(now * 1000), limits.queue_ttl_seconds)
    # Sendet ein Client dieselbe Nachricht erneut (keine Empfangsbestaetigung), ersetzt sie die wartende.
    queued = offline_messages.get(recipient_id, [])
    others = [m for m in queued if not (message_payload["messageId"] and m["messageId"] == message_payload["messageId"]
                                        and m["senderId"] == message_payload["senderId"])]
    size, connected = len(message_payload["encryptedData"]), manager.active_connections
    reason = admit_message(offline_messages, recipient_id, size, limits, others, online=recipient_id in connected)
    if reason == "server_full" and make_room(offline_messages, recipient_id, size, limits, others, connected, int(now * 1000)):
        reason = None
    if reason:
        raise HTTPException(status_code=503 if reason == "server_full" else 429, detail=reason)

    # 1. IMMER im Offline-Speicher ablegen (fuer das HTTP-Polling-Backup der App). Zuerst, denn waehrend der Zustellung
    #    koennen weitere Nachrichten eintreffen oder welche abgeholt werden.
    #    Mit der zufaelligen Nummer bestaetigt der Empfaenger genau dieses Exemplar.
    message_payload["ref"] = secrets.token_hex(8)
    offline_messages[recipient_id] = others + [message_payload]

    # 2. Zusaetzlich sofortige WebSocket-Zustellung in Echtzeit
    await manager.send_personal_message(message_payload, recipient_id)


@app.get("/api/v1/messages/poll")
async def poll_messages(recipientId: str, request: Request, passMin: Optional[str] = None, inviteMin: Optional[str] = None,
                        keep: Optional[str] = None, ack: str = Query(default="", max_length=4096), small: Optional[str] = None):
    """Mit keep=1 (ab App 2.8.1) loescht der Server eine Nachricht erst, wenn die App sie gespeichert hat und ihre Nummer
    beim naechsten Abholen in ack nennt. Aeltere Apps bekommen alles auf einmal, danach ist es geloescht."""
    who = await authenticate(request)
    bind(who, recipientId)
    if who is not None and who.may_use(recipientId):
        passes.set_minimum(who.full, passMin)
        passes.set_minimum(who.full, inviteMin, INVITE)
        box = who.full
    else:
        box = recipientId  # nur observe
    prune_expired(offline_messages, int(time.time() * 1000), limits.queue_ttl_seconds, only=box)
    if keep == "1":
        stored = set(ack.split("."))
        left = [m for m in offline_messages.pop(box, []) if m["ref"] not in stored]
        if left:
            offline_messages[box] = left
        out = portion(left, small == "1")
        # Die Nummern stehen auch in der Kopfzeile: Sie kommt an, selbst wenn der Rest abreisst.
        return JSONResponse({"messages": [for_reader(m, recipientId) for m in out]},
                            headers={"X-Aerox-Refs": ".".join(m["ref"] for m in out)})
    # Liefert alle gepufferten Nachrichten und leert die Warteschlange fuer diesen Empfaenger
    return {"messages": [for_reader(m, recipientId) for m in offline_messages.pop(box, [])]}


@app.websocket("/api/v1/call")
async def call_endpoint(websocket: WebSocket):
    """Gespraech ueber den Server, siehe calls.py. Absichtlich ohne Anmeldung: Wer hier telefoniert, muss der Server nicht wissen."""
    await call_relay.serve(websocket)


@app.websocket("/ws/{trivor_id}")
async def websocket_endpoint(websocket: WebSocket, trivor_id: str):
    res = auth.verify("GET", _raw_path(websocket.scope), _query(websocket.scope), websocket.headers, b"")
    if res.ok:
        auth.count("valid")
        if not res.may_use(trivor_id):
            auth.count("mismatch")
            if auth.enforcing:
                await websocket.close(code=1008)
                return
    else:
        auth.count(res.reason)
        if auth.enforcing:
            await websocket.close(code=1008)
            return

    box = trivor_id  # nur observe
    if res.may_use(trivor_id):
        box = res.full
        passes.set_minimum(box, websocket.query_params.get("passMin"))
        passes.set_minimum(box, websocket.query_params.get("inviteMin"), INVITE)

    await manager.connect(box, websocket, trivor_id)
    try:
        await websocket.send_text(json.dumps({"status": "connected"}))
        while True:
            text = await websocket.receive_text()
            if len(text) > limits.ws_max_text:
                manager.disconnect(box, websocket)
                await websocket.close(code=1009)
                return
            if res.may_use(trivor_id):
                arrivals.report(box, text)
    except WebSocketDisconnect:
        manager.disconnect(box, websocket)
