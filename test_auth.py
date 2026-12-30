import base64
import hashlib
import json
import os
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import auth as auth_module
import main

HOST = "trivor.devteck.de"


class Identity:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.id = auth_module.aerox_id(self.pub)
        self.full = auth_module.full_id(self.pub)

    def headers(self, method, path, query="", body=b"", ts=None, nonce=None, claimed_id=None):
        ts = int(time.time() * 1000) if ts is None else ts
        nonce = nonce or os.urandom(16).hex()
        id_ = claimed_id or self.id
        canonical = "\n".join(["AEROX-SIG-v1", method, HOST, path, query, str(ts), nonce,
                               hashlib.sha256(body).hexdigest(), id_])
        sig = self.key.sign(canonical.encode(), ec.ECDSA(hashes.SHA256()))
        return {
            "X-Aerox-Sig-Version": "1", "X-Aerox-Id": id_,
            "X-Aerox-Pub": base64.b64encode(self.pub).decode(), "X-Aerox-Ts": str(ts),
            "X-Aerox-Nonce": nonce, "X-Aerox-Sig": base64.b64encode(sig).decode(),
        }


@pytest.fixture
def setup():
    def make(mode):
        main.auth = auth_module.Authenticator(mode, HOST)
        main.offline_messages.clear()
        return TestClient(main.app, base_url=f"https://{HOST}")
    return make


def post(client, ident, path, payload, **kw):
    body = json.dumps(payload).encode()
    h = ident.headers("POST", path, body=body, **kw)
    h["Content-Type"] = "application/json"
    return client.post(path, content=body, headers=h)


def msg(sender, recipient, text="x"):
    return {"senderId": sender.id, "recipientId": recipient.full, "encryptedData": text, "msgType": "text"}


def test_valid_flow_enforce(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    assert post(c, a, "/api/v1/auth/register", {"trivorId": a.id, "publicKey": "k", "name": "A"}).status_code == 200
    assert post(c, a, "/api/v1/messages", msg(a, b, "hallo")).status_code == 200
    path, q = "/api/v1/messages/poll", f"recipientId={b.id}"
    r = c.get(f"{path}?{q}", headers=b.headers("GET", path, q))
    assert r.status_code == 200 and r.json()["messages"][0]["encryptedData"] == "hallo"
    assert main.auth.stats()["valid"] == 3


def test_enforce_rejects_unsigned(setup):
    c = setup("enforce"); b = Identity()
    assert c.get(f"/api/v1/messages/poll?recipientId={b.id}").status_code == 401
    assert main.auth.stats()["missing"] == 1


def test_observe_allows_unsigned_but_counts(setup):
    c = setup("observe"); b = Identity()
    assert c.get(f"/api/v1/messages/poll?recipientId={b.id}").status_code == 200
    assert main.auth.stats()["missing"] == 1


def test_cannot_poll_foreign_inbox(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    post(c, a, "/api/v1/messages", msg(a, b, "geheim"))
    path, q = "/api/v1/messages/poll", f"recipientId={b.id}"
    assert c.get(f"{path}?{q}", headers=a.headers("GET", path, q)).status_code == 403
    assert len(main.offline_messages[b.full]) == 1  # nichts abgeholt


def test_cannot_send_as_someone_else(setup):
    c = setup("enforce"); a, b, evil = Identity(), Identity(), Identity()
    r = post(c, evil, "/api/v1/messages", msg(a, b))  # senderId = a, signiert von evil
    assert r.status_code == 403
    assert not main.offline_messages


def test_cannot_claim_foreign_id_header(setup):
    c = setup("enforce"); a, evil = Identity(), Identity()
    r = post(c, evil, "/api/v1/messages", msg(a, a), claimed_id=a.id)
    assert r.status_code == 401  # Hash des Schluessels passt nicht zur ID


def test_replay_is_rejected(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    body = json.dumps(msg(a, b)).encode()
    h = a.headers("POST", "/api/v1/messages", body=body); h["Content-Type"] = "application/json"
    assert c.post("/api/v1/messages", content=body, headers=h).status_code == 200
    assert c.post("/api/v1/messages", content=body, headers=h).status_code == 401
    assert len(main.offline_messages[b.full]) == 1


def test_old_timestamp_is_rejected(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    old = int(time.time() * 1000) - 6 * 60 * 1000
    assert post(c, a, "/api/v1/messages", msg(a, b), ts=old).status_code == 401


def test_tampered_body_is_rejected(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    body = json.dumps(msg(a, b, "original")).encode()
    h = a.headers("POST", "/api/v1/messages", body=body); h["Content-Type"] = "application/json"
    tampered = json.dumps(msg(a, b, "manipuliert")).encode()
    assert c.post("/api/v1/messages", content=tampered, headers=h).status_code == 401


def test_remembers_no_keys(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    assert post(c, a, "/api/v1/messages", msg(a, b)).status_code == 200
    kept = {k: v for k, v in vars(main.auth).items() if k not in ("nonces", "counters", "clock", "_lock")}
    assert kept == {"mode": "enforce", "public_host": HOST}
    assert all(len(n) == 32 for n in main.auth.nonces)


def test_version_needs_no_signature(setup):
    c = setup("enforce")
    assert c.get("/api/v1/version").status_code == 200


def test_websocket_enforce(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    with pytest.raises(WebSocketDisconnect):
        with c.websocket_connect(f"/ws/{a.id}"):
            pass
    path = f"/ws/{a.id}"
    with c.websocket_connect(path, headers=a.headers("GET", path)) as ws:
        assert ws.receive_json() == {"status": "connected"}
    path_b = f"/ws/{b.id}"
    with pytest.raises(WebSocketDisconnect):  # a darf nicht auf b's Kanal
        with c.websocket_connect(path_b, headers=a.headers("GET", path_b)):
            pass


def test_websocket_observe_allows_unsigned(setup):
    c = setup("observe"); a = Identity()
    with c.websocket_connect(f"/ws/{a.id}") as ws:
        assert ws.receive_json() == {"status": "connected"}


def test_stats_endpoint_needs_token(setup, monkeypatch):
    c = setup("observe")
    assert c.get("/api/v1/_auth_stats").status_code == 404
    monkeypatch.setenv("AEROX_ADMIN_TOKEN", "t0ken")
    assert c.get("/api/v1/_auth_stats").status_code == 404
    r = c.get("/api/v1/_auth_stats", headers={"X-Admin-Token": "t0ken"})
    assert r.status_code == 200 and r.json()["mode"] == "observe"


def test_java_client_interop():
    """Signatur, die der echte Android-Code (Java-Provider, SHA256withECDSA) erzeugt hat."""
    path = os.path.join(os.path.dirname(__file__), "interop_vector.json")
    if not os.path.exists(path):
        pytest.skip("interop_vector.json fehlt")
    v = json.load(open(path))
    a = auth_module.Authenticator("enforce", HOST, clock=lambda: v["ts"] / 1000)
    res = a.verify("POST", v["path"], v["query"],
                   {"X-Aerox-Sig-Version": "1", "X-Aerox-Id": v["id"], "X-Aerox-Pub": v["pub"],
                    "X-Aerox-Ts": str(v["ts"]), "X-Aerox-Nonce": v["nonce"], "X-Aerox-Sig": v["sig"]},
                   v["body"].encode())
    assert res.ok, res.reason
    assert res.short == v["id"]
