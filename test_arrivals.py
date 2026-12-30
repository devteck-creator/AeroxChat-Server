"""Sofortige Empfangsbestaetigung: kommt nur vom Empfaenger, nur zum Absender, und haelt nichts auf."""
import asyncio
import json
import threading
import time

import pytest

import arrivals as mod
import main
from arrivals import Arrivals, Busy
from test_auth import Identity
from test_passes import MID, deliver, make_pass, setup  # noqa: F401

PROOF = "ab" * 16


@pytest.fixture
def c(setup, monkeypatch):  # noqa: F811
    monkeypatch.setattr(main, "arrivals", Arrivals())
    with setup() as client:
        yield client


def ask(c, mid=MID):
    return c.post("/api/v1/arrived", json={"messageId": mid})


def ws(c, who):
    path = f"/ws/{who.id}"
    return c.websocket_connect(path, headers=who.headers("GET", path))


def got(mid=MID, proof=PROOF):
    return json.dumps({"got": [mid, proof]})


def test_proof_reaches_waiting_sender(c):
    b = Identity()
    with ws(c, b) as s:
        s.receive_text()
        assert deliver(c, b.id, make_pass(b)).status_code == 200
        assert json.loads(s.receive_text())["messageId"] == MID
        out = {}
        t = threading.Thread(target=lambda: out.update(ask(c).json()))
        t.start()
        time.sleep(0.3)
        assert not out
        start = time.time()
        s.send_text(got())
        t.join(5)
        assert out == {"proof": PROOF} and time.time() - start < 1
        assert ask(c).json() == {"proof": PROOF}  # auch, wenn der Nachweis schneller war als die Frage
        # Noch einmal gesendet: Der Nachweis gilt weiter.
        assert deliver(c, b.id, make_pass(b)).status_code == 200
        assert ask(c).json() == {"proof": PROOF}
        s.send_text(got(proof="cd" * 16))
        time.sleep(0.2)
        assert ask(c).json() == {"proof": PROOF}
    assert main.arrivals.waiting == 0


def test_only_the_recipient_can_report(c, monkeypatch):
    monkeypatch.setattr(mod, "WAIT_SECONDS", 0.3)
    b, eve = Identity(), Identity()
    deliver(c, b.id, make_pass(b))
    with ws(c, eve) as s:
        s.receive_text()
        s.send_text(got())
        time.sleep(0.2)
        assert ask(c).json() == {"proof": None}


@pytest.mark.parametrize("text", ["", "x", "[]", "{}", '{"got":1}', '{"got":[]}', '{"got":[1,2]}', '{"got":["a","b"]}', '{"got":null}',
                                  '{"got":["%s","%s",1]}' % (MID, PROOF), '{"got":["%s","%s"]}' % (MID, "x" * 32), "[" * 250, "9" * 3000])
def test_garbage_changes_nothing(c, text):
    b = Identity()
    deliver(c, b.id, make_pass(b))
    with ws(c, b) as s:
        s.receive_text()
        s.send_text(text)
        s.send_text(got())
        time.sleep(0.2)
        assert ask(c).json() == {"proof": PROOF}


def test_unknown_and_malformed_numbers(c):
    assert ask(c, "f" * 32).status_code == 404
    assert ask(c, "kurz").status_code == 422
    # Eine abgelehnte Nachricht wird nicht vorgemerkt.
    b, eve = Identity(), Identity()
    assert deliver(c, b.id, make_pass(eve)).status_code == 403
    assert ask(c).status_code == 404


def test_not_for_invitations(c):
    from test_invites import invite as make_invite
    b = Identity()
    assert deliver(c, b.id, make_invite(b)).status_code == 200
    assert ask(c).status_code == 404


def test_limits_and_expiry(monkeypatch):
    monkeypatch.setattr(mod, "WAIT_SECONDS", 0.2)
    clock = [0.0]

    async def run():
        a = Arrivals(lambda: clock[0])
        for i in range(mod.MAX_PER_BOX + 50):
            a.expect(f"{i:032x}", "B")
        assert len(a.items) == mod.MAX_PER_BOX
        a.expect("a" * 32, "C")  # ein volles Postfach stoert andere nicht
        assert "a" * 32 in a.items
        waits = [asyncio.create_task(a.wait("a" * 32)) for _ in range(mod.MAX_WAITING_PER_ITEM)]
        await asyncio.sleep(0.05)
        with pytest.raises(Busy):
            await a.wait("a" * 32)
        assert await asyncio.gather(*waits) == [None] * mod.MAX_WAITING_PER_ITEM
        assert a.waiting == 0
        monkeypatch.setattr(mod, "MAX_WAITING", 0)
        with pytest.raises(Busy):
            await a.wait("a" * 32)
        monkeypatch.setattr(mod, "MAX_ITEMS", len(a.items))
        a.expect("b" * 32, "D")
        assert "b" * 32 not in a.items
        clock[0] = mod.KEEP_SECONDS + 1
        a.expect("c" * 32, "B")
        assert list(a.items) == ["c" * 32] and a.per_box == {"B": 1}
        with pytest.raises(KeyError):
            await a.wait("a" * 32)
    asyncio.run(run())


def test_cancelled_wait_frees_its_place():
    async def run():
        a = Arrivals()
        a.expect("a" * 32, "B")
        t = asyncio.create_task(a.wait("a" * 32))
        await asyncio.sleep(0.05)
        assert a.waiting == 1
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
        assert a.waiting == 0 and a.items["a" * 32].waiting == 0
    asyncio.run(run())
