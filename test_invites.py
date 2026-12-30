"""Einladungen aus dem QR-Code: erlauben nur die Kontaktaufnahme."""
import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import main
from passes import INVITE_MAX_BYTES, INVITE_MAX_WAITING
from test_auth import Identity, msg, post
from test_passes import DAY, MID, deliver, make_pass, now_ms, poll, setup  # noqa: F401


def invite(ident, created=None, signer=None, label="AEROX-INVITE-v1", version="2"):
    created = now_ms() if created is None else created
    sig = (signer or ident).key.sign(f"{label}\n{ident.id}\n{created}".encode(), ec.ECDSA(hashes.SHA256()))
    return f"{version}.{base64.b64encode(ident.pub).decode()}.{created}.{base64.b64encode(sig).decode()}"


def test_invite_delivers_without_sender(setup):
    c = setup(); b = Identity()
    assert deliver(c, b.id, invite(b)).status_code == 200
    m = poll(c, b).json()["messages"]
    assert len(m) == 1 and m[0]["senderId"] == ""


def test_reaches_websocket(setup):
    c = setup(); b = Identity()
    with c.websocket_connect(f"/ws/{b.id}", headers=b.headers("GET", f"/ws/{b.id}")) as ws:
        ws.receive_json()
        assert deliver(c, b.id, invite(b)).status_code == 200
        assert ws.receive_json()["encryptedData"] == "AX6.kopf.inhalt"


def test_invite_and_pass_are_not_interchangeable(setup):
    c = setup(); b = Identity()
    assert deliver(c, b.id, "1" + invite(b)[1:]).status_code == 403
    assert deliver(c, b.id, "2" + make_pass(b)[1:]).status_code == 403
    assert deliver(c, b.id, "3" + invite(b)[1:]).status_code == 403


def test_only_for_its_owner(setup):
    c = setup(); b, o = Identity(), Identity()
    assert deliver(c, o.id, invite(b)).status_code == 403
    assert deliver(c, b.id, invite(b, signer=o)).status_code == 403


def test_expires_after_a_month(setup):
    c = setup(); b = Identity(); now = now_ms()
    assert deliver(c, b.id, invite(b, now - 30 * DAY)).status_code == 200
    assert deliver(c, b.id, invite(b, now - 32 * DAY)).status_code == 403
    assert deliver(c, b.id, invite(b, now + DAY)).status_code == 403


def test_blocking_the_code_does_not_touch_passes(setup):
    c = setup(); b = Identity(); now = now_ms()
    poll(c, b, f"&inviteMin={now}")
    assert deliver(c, b.id, invite(b, now - 1000)).status_code == 403
    assert deliver(c, b.id, make_pass(b, now - 1000)).status_code == 200
    assert deliver(c, b.id, invite(b, now), mid="1" * 32).status_code == 200


def test_blocking_passes_does_not_touch_the_code(setup):
    c = setup(); b = Identity(); now = now_ms()
    poll(c, b, f"&passMin={now}")
    assert deliver(c, b.id, make_pass(b, now - 1000)).status_code == 403
    assert deliver(c, b.id, invite(b, now - 1000)).status_code == 200


def test_blocking_by_websocket_with_both_values(setup):
    c = setup(); b = Identity(); now = now_ms(); q = f"passMin={now}&inviteMin={now}"
    with c.websocket_connect(f"/ws/{b.id}?{q}", headers=b.headers("GET", f"/ws/{b.id}", q)) as ws:
        ws.receive_json()
        assert deliver(c, b.id, invite(b, now - 1)).status_code == 403
        assert deliver(c, b.id, make_pass(b, now - 1)).status_code == 403


def test_blocking_only_by_owner(setup):
    c = setup("observe"); b, evil = Identity(), Identity(); now = now_ms()
    path, q = "/api/v1/messages/poll", f"recipientId={b.id}&inviteMin={now}"
    c.get(f"{path}?{q}")
    c.get(f"{path}?{q}", headers=evil.headers("GET", path, q))
    assert deliver(c, b.id, invite(b, now - 1000)).status_code == 200


def test_size(setup):
    c = setup(); b = Identity()
    assert deliver(c, b.id, invite(b), "AX6." + "x" * 11_500).status_code == 200
    assert deliver(c, b.id, invite(b), "AX6." + "x" * INVITE_MAX_BYTES).status_code == 413
    assert deliver(c, b.id, invite(b), "AX6." + "x" * 200_000).status_code == 413
    assert deliver(c, b.id, invite(b), "AX5.offen").status_code == 422


def test_waiting_requests_are_limited(setup):
    c = setup(); a, b = Identity(), Identity(); i = invite(b)
    for n in range(INVITE_MAX_WAITING):
        assert deliver(c, b.id, i, mid=f"{n:032x}").status_code == 200
    r = deliver(c, b.id, i, mid="f" * 32)
    assert r.status_code == 429 and r.json()["detail"] == "queue_full"
    assert deliver(c, b.id, i, "AX6.neu.", mid=f"{0:032x}").status_code == 200  # ersetzt die eigene Kopie
    # Kontakte kommen weiter durch.
    assert deliver(c, b.id, make_pass(b), mid="e" * 32).status_code == 200
    assert post(c, a, "/api/v1/messages", msg(a, b)).status_code == 200
    # Nach dem Abholen ist wieder Platz.
    assert len(poll(c, b).json()["messages"]) == INVITE_MAX_WAITING + 2
    assert deliver(c, b.id, i, mid="f" * 32).status_code == 200


def test_invite_cannot_replace_a_waiting_message(setup):
    c = setup(); b = Identity()
    assert deliver(c, b.id, make_pass(b), "AX6.echt.").status_code == 200
    assert deliver(c, b.id, invite(b), "AX6.falsch.").status_code == 422
    assert [m["encryptedData"] for m in main.offline_messages[b.full]] == ["AX6.echt."]
