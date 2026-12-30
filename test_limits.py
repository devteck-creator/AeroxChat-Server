import json
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import auth as auth_module
import main
from auth import full_id
from size_limits import Limits, admit_message, prune_expired
from test_auth import HOST, Identity, post, msg

B, C = full_id(b"B"), full_id(b"C")


@pytest.fixture
def setup():
    def make(mode="observe", **limits):
        main.auth = auth_module.Authenticator(mode, HOST)
        main.limits = Limits(**limits)
        main._last_prune = 0.0
        main.offline_messages.clear()
        return TestClient(main.app, base_url=f"https://{HOST}")
    yield make
    main.limits = Limits.from_env()


def raw_post(c, body: bytes, path="/api/v1/messages", headers=None):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    return c.post(path, content=body, headers=h)


def body_of(a, b, text):
    return json.dumps({"senderId": a, "recipientId": b, "encryptedData": text, "msgType": "text"}).encode()


# ---- Groesse einer Anfrage

def test_message_under_limit_is_accepted(setup):
    c = setup(max_message_bytes=5000)
    assert raw_post(c, body_of("A", B, "x" * 1000)).status_code == 200


def test_message_over_limit_is_rejected_by_content_length(setup):
    c = setup(max_message_bytes=5000)
    r = raw_post(c, body_of("A", B, "x" * 6000))
    assert r.status_code == 413 and r.json()["detail"] == "too_large"
    assert B not in main.offline_messages


def test_chunked_body_without_content_length_is_rejected(setup):
    c = setup(max_message_bytes=5000)

    def gen():
        data = body_of("A", B, "x" * 6000)
        for i in range(0, len(data), 500):
            yield data[i:i + 500]

    r = c.post("/api/v1/messages", content=gen(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert B not in main.offline_messages


def test_other_routes_have_small_limit(setup):
    c = setup(max_message_bytes=500_000, max_small_bytes=2000)
    big = json.dumps({"trivorId": "A", "publicKey": "k", "name": "n" * 100}).encode() + b" " * 3000
    assert raw_post(c, big, path="/api/v1/auth/register").status_code == 413
    ok = json.dumps({"trivorId": "A", "publicKey": "k", "name": "n"}).encode()
    assert raw_post(c, ok, path="/api/v1/auth/register").status_code == 200


def test_enforce_unsigned_big_message_gets_small_limit(setup):
    c = setup("enforce", max_message_bytes=500_000, max_small_bytes=2000)
    r = raw_post(c, body_of("A", B, "x" * 10_000))
    assert r.status_code == 413  # kein Signatur-Kopf: gar nicht erst gross lesen


def test_enforce_signed_big_message_is_accepted(setup):
    c = setup("enforce", max_message_bytes=500_000, max_small_bytes=2000)
    a, b = Identity(), Identity()
    assert post(c, a, "/api/v1/messages", msg(a, b, "x" * 10_000)).status_code == 200


def test_version_route_still_works(setup):
    c = setup()
    assert c.get("/api/v1/version").status_code == 200


# ---- Felder

def test_field_lengths(setup):
    c = setup()
    assert raw_post(c, json.dumps({"trivorId": "A", "publicKey": "k", "name": "n" * 300}).encode(),
                    path="/api/v1/auth/register").status_code == 422
    assert raw_post(c, json.dumps({"senderId": "A" * 65, "recipientId": B, "encryptedData": "x"}).encode()).status_code == 422
    assert raw_post(c, json.dumps({"senderId": "A", "recipientId": B, "encryptedData": "x", "msgType": "t" * 33}).encode()).status_code == 422


def test_register_stores_nothing(setup):
    c = setup()
    r = raw_post(c, json.dumps({"trivorId": "A", "publicKey": "k", "name": "geheim"}).encode(), path="/api/v1/auth/register")
    assert r.status_code == 200
    assert not hasattr(main, "registered_users") and not main.offline_messages


# ---- Warteschlange

def test_queue_message_count_cap(setup):
    c = setup(queue_max_messages=3)
    for _ in range(3):
        assert raw_post(c, body_of("A", B, "x")).status_code == 200
    r = raw_post(c, body_of("A", B, "x"))
    assert r.status_code == 429 and r.json()["detail"] == "queue_full"
    assert len(main.offline_messages[B]) == 3
    # andere Empfaenger sind nicht betroffen
    assert raw_post(c, body_of("A", C, "x")).status_code == 200


def test_queue_byte_cap_and_recovery_after_poll(setup):
    c = setup(queue_max_bytes=1000)
    assert raw_post(c, body_of("A", B, "x" * 600)).status_code == 200
    assert raw_post(c, body_of("A", B, "x" * 600)).status_code == 429
    r = c.get(f"/api/v1/messages/poll?recipientId={B}")
    assert len(r.json()["messages"]) == 1
    assert raw_post(c, body_of("A", B, "x" * 600)).status_code == 200


def test_total_cap(setup):
    c = setup(queue_total_bytes=1000)
    assert raw_post(c, body_of("A", B, "x" * 600)).status_code == 200
    r = raw_post(c, body_of("A", C, "x" * 600))
    assert r.status_code == 503 and r.json()["detail"] == "server_full"


def test_rejected_message_is_not_delivered_by_websocket(setup):
    c = setup(queue_max_messages=1)
    with c.websocket_connect(f"/ws/{B}") as ws:
        assert ws.receive_json()["status"] == "connected"
        assert raw_post(c, body_of("A", B, "eins")).status_code == 200
        assert ws.receive_json()["encryptedData"] == "eins"
        assert raw_post(c, body_of("A", B, "zwei")).status_code == 429
        assert len(main.offline_messages[B]) == 1


def test_expired_messages_are_dropped_on_poll(setup):
    c = setup(queue_ttl_seconds=60)
    assert raw_post(c, body_of("A", B, "alt")).status_code == 200
    main.offline_messages[B][0]["timestamp"] -= 120_000
    assert raw_post(c, body_of("A", B, "neu")).status_code == 200
    r = c.get(f"/api/v1/messages/poll?recipientId={B}")
    assert [m["encryptedData"] for m in r.json()["messages"]] == ["neu"]


def test_expired_messages_do_not_block_the_queue(setup):
    c = setup(queue_max_messages=1, queue_ttl_seconds=60)
    assert raw_post(c, body_of("A", B, "alt")).status_code == 200
    main.offline_messages[B][0]["timestamp"] -= 120_000
    assert raw_post(c, body_of("A", B, "neu")).status_code == 200


# ---- WebSocket

def test_websocket_big_text_closes_connection(setup):
    c = setup(ws_max_text=100)
    with c.websocket_connect(f"/ws/{B}") as ws:
        ws.receive_json()
        ws.send_text("x" * 500)
        with pytest.raises(WebSocketDisconnect) as e:
            ws.receive_text()
        assert e.value.code == 1009
    assert B not in main.manager.active_connections


def test_websocket_small_text_is_fine(setup):
    c = setup(ws_max_text=100)
    with c.websocket_connect(f"/ws/{B}") as ws:
        ws.receive_json()
        ws.send_text("ping")
        assert B in main.manager.active_connections


# ---- reine Funktionen

def test_admit_and_prune_functions():
    lim = Limits(queue_max_messages=2, queue_max_bytes=10, queue_total_bytes=15)
    q = {"B": [{"encryptedData": "xxxx", "timestamp": 1000}]}
    assert admit_message(q, "B", 4, lim) is None
    assert admit_message(q, "B", 7, lim) == "queue_full"
    q["C"] = [{"encryptedData": "x" * 9, "timestamp": 1000}]
    assert admit_message(q, "D", 4, lim) == "server_full"
    assert prune_expired(q, now_ms=1_000_000, ttl_seconds=1) == 2
    assert q == {}


def test_limits_from_env(monkeypatch):
    monkeypatch.setenv("AEROX_MAX_MESSAGE_BYTES", "12345")
    monkeypatch.setenv("AEROX_QUEUE_MAX_MESSAGES", "kaputt")
    lim = Limits.from_env()
    assert lim.max_message_bytes == 12345
    assert lim.queue_max_messages == 500  # ungueltiger Wert: Standard


def test_resent_message_replaces_waiting_copy(setup):
    c = setup(queue_max_messages=2)

    def send(mid, text, sender="A"):
        body = json.dumps({"senderId": sender, "recipientId": B, "encryptedData": text, "messageId": mid}).encode()
        return raw_post(c, body).status_code

    assert send("m1", "eins") == 200
    assert send("m2", "zwei") == 200
    # voll, aber ein Neuversand ersetzt nur seine eigene Kopie
    assert send("m1", "eins") == 200
    assert [m["messageId"] for m in main.offline_messages[B]] == ["m2", "m1"]
    # fremder Absender kann mit gleicher Nummer nichts ersetzen
    assert send("m1", "x", sender="C") == 429
