"""Stufe 3: Adresse ist nur noch die lange ID. Anmelden darf sich eine aeltere App weiter mit der kurzen, denn das Postfach
ergibt sich aus ihrem ganzen Schluessel."""
import re

import pytest
from starlette.websockets import WebSocketDisconnect

import auth as auth_module
import main
from auth import full_id, is_full
from test_auth import Identity, post
from test_passes import deliver, make_pass, now_ms, setup  # noqa: F401


def poll(c, ident, address, extra=""):
    path, q = "/api/v1/messages/poll", f"recipientId={address}{extra}"
    return c.get(f"{path}?{q}", headers=ident.headers("GET", path, q, claimed_id=address))


def send(c, a, sender, recipient, text):
    body = {"senderId": sender, "recipientId": recipient, "encryptedData": text, "msgType": "text", "messageId": text}
    return post(c, a, "/api/v1/messages", body, claimed_id=sender)


def texts(r):
    assert r.status_code == 200
    return [m["encryptedData"] for m in r.json()["messages"]]


def same_short(monkeypatch, *idents):
    """Ein zweiter Schluessel mit derselben kurzen ID laesst sich im Test nicht finden, also wird die Kuerzung ersetzt."""
    real, pubs = auth_module.aerox_id, {i.pub for i in idents}
    fake = lambda pub: idents[0].id if pub in pubs else real(pub)  # noqa: E731
    monkeypatch.setattr(auth_module, "aerox_id", fake)
    monkeypatch.setattr("passes.aerox_id", fake)
    for i in idents:
        i.id = idents[0].id


def test_form():
    i = Identity()
    assert re.fullmatch(r"AER(-[0-9A-F]{4}){8}", i.full) and i.full.startswith(i.id + "-") and len(i.full) == 43


def test_same_value_as_the_app():
    # Derselbe Wert steht in FullIdTest der App.
    assert full_id(b"AeroxChat") == "AER-54CE-19A6-1D58-334C-40E4-DBCE-9759-2A34"


def test_is_full():
    i = Identity()
    assert is_full(i.full)
    wrong = i.full[:-1] + ("0" if i.full[-1] != "0" else "1")
    for bad in (i.id, wrong, i.full.lower(), i.full + "\n", i.full + "-0000", i.full[:23], "", "B", "AER-" + "-".join(["GGGG"] * 8)):
        assert not is_full(bad), bad


@pytest.mark.parametrize("sender", ["id", "full"])
@pytest.mark.parametrize("to", ["id", "full"])
@pytest.mark.parametrize("reader", ["id", "full"])
def test_every_mix_of_versions(setup, sender, to, reader):
    c = setup(); a, b = Identity(), Identity()
    assert send(c, a, getattr(a, sender), b.full, "offen").status_code == 200
    # Mit Ausweis darf eine aeltere App noch die kurze nennen: Zugestellt wird an den Schluessel im Ausweis.
    assert deliver(c, getattr(b, to), make_pass(b), "AX6.verborgen.").status_code == 200
    r = poll(c, b, getattr(b, reader))
    # Den Absender erfaehrt jede App in der Form, mit der sie sich selbst anmeldet.
    assert {m["encryptedData"]: m["senderId"] for m in r.json()["messages"]} == {"offen": getattr(a, reader), "AX6.verborgen.": ""}
    assert not main.offline_messages


@pytest.mark.parametrize("reader", ["id", "full"])
@pytest.mark.parametrize("to", ["id", "full"])
def test_websocket(setup, reader, to):
    c = setup(); a, b = Identity(), Identity(); path = f"/ws/{getattr(b, reader)}"
    with c.websocket_connect(path, headers=b.headers("GET", path, claimed_id=getattr(b, reader))) as ws:
        ws.receive_json()
        assert send(c, a, a.full, b.full, "x").status_code == 200
        assert ws.receive_json()["senderId"] == getattr(a, reader)
        assert deliver(c, getattr(b, to), make_pass(b)).status_code == 200
        assert ws.receive_json()["encryptedData"] == "AX6.kopf.inhalt"


def test_short_address_is_refused(setup):
    c = setup(); a, b = Identity(), Identity()
    poll(c, b, b.id)
    for bad in (b.id, b.full[:-1] + ("0" if b.full[-1] != "0" else "1"), b.full.lower(), "x"):
        r = send(c, a, a.full, bad, "x")
        assert r.status_code == 410 and r.json()["detail"] == "short_address"
    assert not main.offline_messages


def test_login_and_address_may_differ_in_form(setup):
    c = setup(); b = Identity(); path, q = "/api/v1/messages/poll", f"recipientId={b.id}"
    assert c.get(f"{path}?{q}", headers=b.headers("GET", path, q, claimed_id=b.full)).status_code == 200


def test_foreign_or_wrong_long_id_is_refused(setup):
    c = setup(); a, b = Identity(), Identity()
    wrong = a.full[:-1] + ("0" if a.full[-1] != "0" else "1")
    for claimed in (b.full, wrong, a.full.lower(), a.full + "-0000", a.full[:23]):
        assert poll(c, a, claimed).status_code == 401
    path, q = "/api/v1/messages/poll", f"recipientId={b.full}"
    assert c.get(f"{path}?{q}", headers=a.headers("GET", path, q, claimed_id=a.full)).status_code == 403
    ws_path = f"/ws/{b.full}"
    with pytest.raises(WebSocketDisconnect):
        with c.websocket_connect(ws_path, headers=a.headers("GET", ws_path, claimed_id=a.full)):
            pass
    assert send(c, a, b.full, b.full, "x").status_code == 401
    assert deliver(c, a.full, make_pass(b)).status_code == 403


@pytest.mark.parametrize("first", ["owner", "evil"])
def test_same_short_id_changes_nothing(setup, monkeypatch, first):
    """Jemand hat einen anderen Schluessel mit derselben kurzen ID. Egal, wer sich zuerst meldet: Jeder bekommt nur seines."""
    c = setup(); owner, evil, a = Identity(), Identity(), Identity()
    same_short(monkeypatch, owner, evil)
    assert owner.full != evil.full
    for i in ((owner, evil) if first == "owner" else (evil, owner)):
        for form in (i.id, i.full):
            assert texts(poll(c, i, form)) == []
    assert deliver(c, owner.id, make_pass(owner), "AX6.alt.", mid="1" * 32).status_code == 200
    assert deliver(c, owner.full, make_pass(owner), "AX6.neu.", mid="2" * 32).status_code == 200
    assert send(c, a, a.full, owner.full, "lang").status_code == 200
    assert send(c, a, a.full, owner.id, "kurz").status_code == 410
    assert texts(poll(c, evil, evil.id)) == [] and texts(poll(c, evil, evil.full)) == []
    # Auch eine aeltere App des Besitzers wird nicht mehr ausgesperrt.
    assert texts(poll(c, owner, owner.id)) == ["AX6.alt.", "AX6.neu.", "lang"]
    # Der Empfaenger sieht an der langen ID, welcher von beiden schreibt.
    assert send(c, evil, evil.full, a.full, "x").status_code == 200
    assert poll(c, a, a.full).json()["messages"][0]["senderId"] == evil.full


@pytest.mark.parametrize("form", ["id", "full"])
def test_same_short_id_on_the_websocket(setup, monkeypatch, form):
    c = setup(); owner, evil, a = Identity(), Identity(), Identity()
    same_short(monkeypatch, owner, evil)
    path = f"/ws/{getattr(owner, form)}"; bad = f"/ws/{getattr(evil, form)}"
    with c.websocket_connect(path, headers=owner.headers("GET", path, claimed_id=getattr(owner, form))) as ws:
        ws.receive_json()
        with c.websocket_connect(bad, headers=evil.headers("GET", bad, claimed_id=getattr(evil, form))) as other:
            other.receive_json()
            assert set(main.manager.active_connections) == {owner.full, evil.full}
            assert send(c, a, a.full, owner.full, "x").status_code == 200
            assert ws.receive_json()["encryptedData"] == "x"


def test_revoked_pass_counts_for_both_forms(setup):
    c = setup(); b = Identity(); now = now_ms(); old = make_pass(b, now - 5000)
    poll(c, b, b.full, f"&passMin={now}")
    assert deliver(c, b.id, old).status_code == 403
    assert deliver(c, b.full, old).status_code == 403
    assert deliver(c, b.full, make_pass(b, now)).status_code == 200


def test_waiting_messages_keep_their_order(setup):
    c = setup(); a, b = Identity(), Identity()
    for i, sender in enumerate((a.id, a.full, a.id, a.full)):
        assert send(c, a, sender, b.full, str(i)).status_code == 200
    assert texts(poll(c, b, b.full)) == ["0", "1", "2", "3"]


def test_no_public_description(setup):
    c = setup()
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert c.get(path).status_code == 404
    assert c.get("/api/v1/version").status_code == 200
