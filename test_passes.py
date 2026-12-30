import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

import auth as auth_module
import main
from passes import MAX_MINIMA, PassChecker
from size_limits import Limits
from test_auth import HOST, Identity, msg, post

DAY = 24 * 3600 * 1000
MID = "0123456789abcdef0123456789abcdef"


def now_ms():
    return int(time.time() * 1000)


def make_pass(ident, created=None, signer=None, claimed=None):
    created = now_ms() if created is None else created
    text = f"AEROX-PASS-v1\n{claimed or ident.id}\n{created}".encode()
    sig = (signer or ident).key.sign(text, ec.ECDSA(hashes.SHA256()))
    return f"1.{base64.b64encode(ident.pub).decode()}.{created}.{base64.b64encode(sig).decode()}"


@pytest.fixture
def setup():
    def make(mode="enforce", **limits):
        main.auth = auth_module.Authenticator(mode, HOST)
        main.passes = PassChecker()
        main.limits = Limits(**limits)
        main._last_prune = 0.0
        main.offline_messages.clear()
        return TestClient(main.app, base_url=f"https://{HOST}")
    yield make
    main.limits = Limits.from_env()


def deliver(c, to, header, data="AX6.kopf.inhalt", mid=MID):
    h = {"Content-Type": "application/json"}
    if header is not None:
        h["X-Aerox-Pass"] = header
    return c.post("/api/v1/deliver", content=json.dumps({"recipientId": to, "encryptedData": data, "messageId": mid}), headers=h)


def poll(c, ident, extra=""):
    path, q = "/api/v1/messages/poll", f"recipientId={ident.id}{extra}"
    return c.get(f"{path}?{q}", headers=ident.headers("GET", path, q))


def test_delivers_without_any_sender(setup):
    c = setup(); b = Identity()
    assert deliver(c, b.id, make_pass(b)).status_code == 200
    m = poll(c, b).json()["messages"]
    assert len(m) == 1 and m[0]["encryptedData"] == "AX6.kopf.inhalt"
    assert m[0]["senderId"] == "" and m[0]["msgType"] == "text" and m[0]["durationMs"] == 0


def test_reaches_websocket(setup):
    c = setup(); b = Identity()
    with c.websocket_connect(f"/ws/{b.id}", headers=b.headers("GET", f"/ws/{b.id}")) as ws:
        ws.receive_json()
        assert deliver(c, b.id, make_pass(b)).status_code == 200
        assert ws.receive_json()["senderId"] == ""


def test_pass_is_required_even_in_observe(setup):
    c = setup("observe"); b = Identity()
    for bad in (None, "", "kaputt", "1.a.b.c", "2" + make_pass(b)[1:], "1." + "A" * 5000 + ".1.x"):
        r = deliver(c, b.id, bad)
        assert r.status_code == 403 and r.json()["detail"] == "pass_rejected"
    assert not main.offline_messages


def test_pass_only_for_its_owner(setup):
    c = setup(); b, other = Identity(), Identity()
    assert deliver(c, other.id, make_pass(b)).status_code == 403
    # von jemand anderem unterschrieben, oder Zeit nachtraeglich geaendert
    assert deliver(c, b.id, make_pass(b, signer=other)).status_code == 403
    v, pub, created, sig = make_pass(b).split(".")
    assert deliver(c, b.id, ".".join([v, pub, str(int(created) + 1), sig])).status_code == 403


def test_request_signature_is_no_pass(setup):
    c = setup(); b = Identity()
    h = b.headers("GET", "/api/v1/messages/poll", f"recipientId={b.id}")
    assert deliver(c, b.id, f"1.{h['X-Aerox-Pub']}.{h['X-Aerox-Ts']}.{h['X-Aerox-Sig']}").status_code == 403


def test_age_limits(setup):
    c = setup(); b = Identity(); now = now_ms()
    assert deliver(c, b.id, make_pass(b, now - 45 * DAY)).status_code == 200
    assert deliver(c, b.id, make_pass(b, now - 47 * DAY)).status_code == 403
    assert deliver(c, b.id, make_pass(b, now + 5 * 60_000)).status_code == 200
    assert deliver(c, b.id, make_pass(b, now + DAY)).status_code == 403


def test_minimum_blocks_older_passes(setup):
    c = setup(); b = Identity(); now = now_ms()
    old, new = make_pass(b, now - 5000), make_pass(b, now)
    poll(c, b, f"&passMin={now}")
    assert deliver(c, b.id, old).status_code == 403
    assert deliver(c, b.id, new).status_code == 200
    # Der Wert sinkt nicht wieder.
    poll(c, b, "&passMin=1"); poll(c, b)
    assert deliver(c, b.id, old).status_code == 403


def test_minimum_by_websocket(setup):
    c = setup(); b = Identity(); now = now_ms(); q = f"passMin={now}"
    with c.websocket_connect(f"/ws/{b.id}?{q}", headers=b.headers("GET", f"/ws/{b.id}", q)) as ws:
        ws.receive_json()
        assert deliver(c, b.id, make_pass(b, now - 1)).status_code == 403


def test_minimum_only_by_owner_and_sane(setup):
    c = setup("observe"); b, evil = Identity(), Identity(); now = now_ms()
    path, q = "/api/v1/messages/poll", f"recipientId={b.id}&passMin={now}"
    c.get(f"{path}?{q}")                                      # nicht angemeldet
    c.get(f"{path}?{q}", headers=evil.headers("GET", path, q))  # jemand anderes
    assert deliver(c, b.id, make_pass(b, now - 1000)).status_code == 200
    for junk in ("abc", "-5", "9" * 40, ""):
        assert poll(c, b, f"&passMin={junk}").status_code == 200
    assert deliver(c, b.id, make_pass(b, now - 1000)).status_code == 200
    # Weit in der Zukunft: sperrt hoechstens bis kurz nach jetzt.
    poll(c, b, "&passMin=999999999999999")
    assert main.passes.minima[b.full] <= now_ms() + 15 * 60_000


def test_restart_forgets_minimum_until_next_poll(setup):
    c = setup(); b = Identity(); now = now_ms(); old = make_pass(b, now - 5000)
    poll(c, b, f"&passMin={now}")
    c = setup()
    assert deliver(c, b.id, old).status_code == 200
    poll(c, b, f"&passMin={now}")
    assert deliver(c, b.id, old).status_code == 403


def test_minima_are_bounded():
    p = PassChecker()
    for i in range(MAX_MINIMA + 10):
        p.set_minimum(f"id{i}", "1")
    assert len(p.minima) == MAX_MINIMA


def test_size_limits(setup):
    c = setup(max_message_bytes=50_000, max_small_bytes=2000); b, o = Identity(), Identity()
    big = "AX6.k." + "x" * 10_000
    assert deliver(c, b.id, make_pass(b), big).status_code == 200
    assert deliver(c, b.id, None, big).status_code == 413
    assert deliver(c, b.id, make_pass(b, signer=o), big).status_code == 413
    assert deliver(c, b.id, make_pass(b), "AX6.k." + "x" * 60_000).status_code == 413


def test_only_sealed_format_and_number(setup):
    c = setup(); b = Identity(); p = make_pass(b)
    assert deliver(c, b.id, p, "AX5.offen").status_code == 422
    for mid in ("", "kurz", "Z" * 32, MID + "0", MID + "\n"):
        assert deliver(c, b.id, p, mid=mid).status_code == 422


def test_queue_rules_apply(setup):
    c = setup(queue_max_messages=2); a, b = Identity(), Identity(); p = make_pass(b)
    poll(c, b)
    assert deliver(c, b.id, p, mid="1" * 32).status_code == 200
    assert deliver(c, b.id, p, mid="2" * 32).status_code == 200
    assert deliver(c, b.id, p, mid="3" * 32).status_code == 429
    assert deliver(c, b.id, p, "AX6.neu.", mid="1" * 32).status_code == 200  # ersetzt die eigene Kopie
    assert post(c, a, "/api/v1/messages", msg(a, b)).status_code == 429
    assert [m["encryptedData"] for m in main.offline_messages[b.full]] == ["AX6.kopf.inhalt", "AX6.neu."]


def test_signed_way_still_works_next_to_it(setup):
    c = setup(); a, b = Identity(), Identity()
    assert post(c, a, "/api/v1/messages", msg(a, b, "alt")).status_code == 200
    assert deliver(c, b.id, make_pass(b)).status_code == 200
    assert [m["senderId"] for m in poll(c, b).json()["messages"]] == [a.id, ""]
