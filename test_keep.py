"""Der Server loescht eine Nachricht erst, wenn die App sie gespeichert hat (keep=1, ab App 2.8.1)."""
import json

import main
from test_auth import Identity, msg, post, setup  # noqa: F401  (setup ist eine Fixture)
from test_reconnect import FakeSocket

PATH = "/api/v1/messages/poll"


def poll(c, who, extra=""):
    q = f"recipientId={who.full}{extra}"
    return c.get(f"{PATH}?{q}", headers=who.headers("GET", PATH, q, claimed_id=who.full))


def keep(c, who, *refs, small=False):
    r = poll(c, who, "&keep=1" + (f"&ack={'.'.join(refs)}" if refs else "") + ("&small=1" if small else ""))
    assert r.status_code == 200
    m = r.json()["messages"]
    assert r.headers["x-aerox-refs"] == ".".join(x["ref"] for x in m)
    return m


def send(c, a, b, *texts):
    for i, t in enumerate(texts):
        assert post(c, a, "/api/v1/messages", {**msg(a, b, t), "messageId": f"{t[:20]}-{i}"}).status_code == 200


def test_message_stays_until_acknowledged(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    send(c, a, b, "hallo")
    first = keep(c, b)
    assert [m["encryptedData"] for m in first] == ["hallo"]
    assert keep(c, b) == first  # Uebertragung abgerissen: noch da
    assert keep(c, b, first[0]["ref"]) == []
    assert main.offline_messages == {}


def test_only_the_named_message_is_deleted(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    send(c, a, b, "eins", "zwei")
    one, two = keep(c, b)
    assert keep(c, b, "0" * 16, one["ref"]) == [two]


def test_nobody_else_can_acknowledge(setup):
    c = setup("enforce"); a, b, x = Identity(), Identity(), Identity()
    send(c, a, b, "hallo")
    ref = keep(c, b)[0]["ref"]
    assert keep(c, x, ref) == []
    q = f"recipientId={b.full}&keep=1&ack={ref}"
    assert c.get(f"{PATH}?{q}", headers=x.headers("GET", PATH, q, claimed_id=x.full)).status_code == 403
    assert c.get(f"{PATH}?{q}").status_code == 401
    assert len(keep(c, b)) == 1


def test_resent_copy_is_not_deleted_by_the_old_number(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    send(c, a, b, "hallo")
    old = keep(c, b)[0]["ref"]
    send(c, a, b, "hallo")
    new = keep(c, b, old)
    assert len(new) == 1 and new[0]["ref"] != old


def test_older_app_gets_everything_and_it_is_deleted(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    send(c, a, b, "eins", "zwei")
    r = poll(c, b)
    assert [m["encryptedData"] for m in r.json()["messages"]] == ["eins", "zwei"] and "x-aerox-refs" not in r.headers
    assert main.offline_messages == {}


def test_portions(setup, monkeypatch):
    c = setup("enforce"); a, b = Identity(), Identity()
    monkeypatch.setattr(main, "PORTION_BYTES", 100)
    send(c, a, b, "G" * 150, "a" * 60, "b" * 60, "H" * 150)
    got = []
    m = keep(c, b)
    while m:
        got.append([x["encryptedData"][0] for x in m])
        m = keep(c, b, *[x["ref"] for x in m])
    # Kleines zuerst und in Reihenfolge, Grosses einzeln.
    assert got == [["a"], ["b"], ["G"], ["H"]]


def test_large_ones_can_be_postponed(setup, monkeypatch):
    c = setup("enforce"); a, b = Identity(), Identity()
    monkeypatch.setattr(main, "PORTION_BYTES", 100)
    send(c, a, b, "G" * 150)
    assert keep(c, b, small=True) == []
    assert len(keep(c, b)) == 1


def test_portion_is_limited_in_number(setup):
    c = setup("enforce"); a, b = Identity(), Identity()
    send(c, a, b, *["x"] * 60)
    first = keep(c, b)
    assert len(first) == main.PORTION_MESSAGES
    assert len(keep(c, b, *[m["ref"] for m in first])) == 10


def test_pushed_message_carries_its_number(setup):
    import asyncio
    c = setup("enforce"); a, b = Identity(), Identity()
    ws = FakeSocket()
    asyncio.run(main.manager.connect(b.full, ws, b.full))
    try:
        send(c, a, b, "hallo")
    finally:
        main.manager.disconnect(b.full, ws)
    assert keep(c, b, json.loads(ws.got[0])["ref"]) == []


def test_too_long_acknowledgement_is_refused(setup):
    c = setup("enforce"); b = Identity()
    assert poll(c, b, "&keep=1&ack=" + "a" * 5000).status_code == 422
