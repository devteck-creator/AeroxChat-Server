"""Netzwechsel: Die alte WebSocket-Verbindung laeuft oft erst ab, wenn die neue schon steht."""
import asyncio
import time
from types import SimpleNamespace

import main


class FakeSocket:
    def __init__(self, hang=False):
        self.got, self.hang, self.state = [], hang, SimpleNamespace()

    async def accept(self):
        pass

    async def send_text(self, text):
        if self.hang:
            await asyncio.sleep(60)
        self.got.append(text)


def payload(mid):
    return {"messageId": mid, "senderId": "", "encryptedData": "x", "timestamp": int(time.time() * 1000)}


def fresh(monkeypatch):
    monkeypatch.setattr(main, "manager", main.ConnectionManager())
    monkeypatch.setattr(main, "offline_messages", {})
    return main.manager


def test_old_connection_does_not_remove_the_new_one(monkeypatch):
    m = fresh(monkeypatch)
    old, new = FakeSocket(), FakeSocket()

    async def go():
        await m.connect("AER-X", old, "AER-X")
        await m.connect("AER-X", new, "AER-X")
        m.disconnect("AER-X", old)
        await main.enqueue("AER-X", payload("1"))
        assert len(new.got) == 1 and old.got == []
        m.disconnect("AER-X", new)
        assert m.active_connections == {}

    asyncio.run(go())


def test_dead_connection_does_not_hold_up_the_sender(monkeypatch):
    m = fresh(monkeypatch)
    monkeypatch.setattr(main, "PUSH_TIMEOUT_SECONDS", 0.05)

    async def go():
        await m.connect("AER-X", FakeSocket(hang=True), "AER-X")
        start = time.monotonic()
        await asyncio.gather(main.enqueue("AER-X", payload("1")), main.enqueue("AER-X", payload("2")))
        assert time.monotonic() - start < 5

    asyncio.run(go())
    # Beide liegen zum Abholen bereit, keine hat die andere ueberschrieben.
    assert sorted(x["messageId"] for x in main.offline_messages["AER-X"]) == ["1", "2"]
