"""Ein Fremder mit beliebig vielen Schluesseln soll den Server nicht mit wenigen Anfragen fuer alle verstopfen koennen."""
import asyncio
import random

import pytest

import auth as auth_module
import main
import size_limits
from size_limits import BodyLimitMiddleware, Limits, Mailboxes, admit_message, make_room, msg_size, prune_expired
from test_auth import HOST, Identity, msg, post, setup  # noqa: F401  (setup ist eine Fixture)

KB, MB = 1024, 1024 * 1024


@pytest.fixture(autouse=True)
def fresh():
    main.offline_messages.clear()
    yield
    main.limits = Limits.from_env()
    main.offline_messages.clear()


def item(size, mid=""):
    return {"encryptedData": "x" * size, "messageId": mid, "senderId": "", "timestamp": 0}


def fill(q, lim, size, online=False):
    """Fuellt mit immer neuen Empfaengern, bis nichts mehr geht. Gibt die Zahl der Nachrichten zurueck."""
    n = 0
    data = "x" * size
    while admit_message(q, f"evil{size}-{n}", size, lim, online=online) is None:
        q[f"evil{size}-{n}"] = [{"encryptedData": data, "timestamp": 0}]
        n += 1
    return n


# ---- Speicher

def test_big_messages_leave_room_for_text():
    lim, q = Limits(), Mailboxes()
    assert fill(q, lim, 72 * MB) == 5
    fill(q, lim, 100 * KB)
    assert q.bytes <= lim.queue_total_bytes * 3 // 4
    assert admit_message(q, "freund", 72 * MB, lim) == "server_full"
    assert admit_message(q, "freund", 11 * KB, lim) is None


def test_filling_with_small_ones_takes_many_and_online_still_works():
    lim, q = Limits(), Mailboxes()
    fill(q, lim, 72 * MB)
    fill(q, lim, 100 * KB)
    assert fill(q, lim, 64 * KB) >= 1500
    fill(q, lim, KB)
    assert admit_message(q, "freund", 11 * KB, lim) == "server_full"
    assert admit_message(q, "freund", 11 * KB, lim, online=True) is None


def test_text_passes_even_if_a_photo_is_waiting():
    lim, q = Limits(), Mailboxes()
    q["freund"] = [item(5 * MB)]
    fill(q, lim, 72 * MB)
    fill(q, lim, 100 * KB)
    assert admit_message(q, "freund", 11 * KB, lim) is None


def test_many_tiny_messages_are_limited_too():
    lim, q = Limits(queue_total_messages=160), Mailboxes()
    assert fill(q, lim, 4) == 150
    assert admit_message(q, "freund", 4, lim, online=True) is None


def test_replacing_a_waiting_copy_always_works():
    lim, q = Limits(), Mailboxes()
    q["freund"] = [item(5 * MB, "1")]
    fill(q, lim, 72 * MB)
    fill(q, lim, 100 * KB)
    assert admit_message(q, "freund", 5 * MB, lim, waiting=[]) is None
    assert admit_message(q, "freund", 6 * MB, lim, waiting=[]) == "server_full"


def test_running_totals_stay_right():
    rnd, q = random.Random(1), Mailboxes()
    for i in range(3000):
        k = str(rnd.randrange(20))
        what = rnd.randrange(5)
        if what < 3:
            q[k] = [m for m in q.get(k, []) if rnd.random() < 0.9] + [{**item(rnd.choice((rnd.randrange(50), 64 * KB, 64 * KB + 1))), "timestamp": i}]
        elif what == 3:
            q.pop(k, [])
        else:
            prune_expired(q, i, 1 if rnd.random() < 0.1 else 0, only=k)
        assert q.bytes == sum(msg_size(m) for v in q.values() for m in v)
        assert q.big == sum(msg_size(m) for v in q.values() for m in v if msg_size(m) > size_limits.SMALL_BYTES)
        assert q.count == sum(len(v) for v in q.values())


def test_text_arrives_while_a_stranger_floods(setup):
    c = setup("enforce"); a, b, evil = Identity(), Identity(), Identity()
    main.limits = Limits(max_message_bytes=8 * MB, queue_max_bytes=16 * MB, queue_total_bytes=16 * MB)
    codes = [post(c, evil, "/api/v1/messages", msg(evil, Identity(), "x" * 3 * MB)).status_code for _ in range(6)]
    assert codes == [200] * 4 + [503] * 2
    assert post(c, a, "/api/v1/messages", msg(a, b, "hallo")).status_code == 200
    assert main.offline_messages.bytes == sum(msg_size(m) for v in main.offline_messages.values() for m in v)


# ---- Platz fuer verbundene Empfaenger

NOW = 10 * 24 * 3600 * 1000
MINUTE = 60 * 1000


def put(q, box, size, lim, connected=(), now=NOW, mid=""):
    """Wie main.enqueue: True, wenn die Nachricht einen Platz bekommen hat."""
    others = q.get(box, [])
    reason = admit_message(q, box, size, lim, others, online=box in connected)
    if reason and not (reason == "server_full" and make_room(q, box, size, lim, others, connected, now)):
        return False
    q[box] = others + [{"encryptedData": "x" * size, "timestamp": now, "messageId": mid}]
    return True


def flood(q, lim, connected=(), now=NOW, sizes=(72 * MB, 20 * MB, 4 * MB, 1 * MB, 100 * KB), limit=10_000):
    """Fuellt mit immer neuen Empfaengern. [connected]: Der Angreifer verbindet sie alle."""
    n = 0
    for size in sizes:
        while n < limit and admit_message(q, f"evil{n}", size, lim, online=bool(connected)) is None:
            q[f"evil{n}"] = [{"encryptedData": "x" * size, "timestamp": now, "messageId": ""}]
            n += 1
    return {f"evil{i}" for i in range(n)}


def test_photo_reaches_connected_friend_while_strangers_fill_everything():
    lim, q = Limits(), Mailboxes()
    flood(q, lim)
    assert not put(q, "freund", 2 * MB, lim)
    for size in (200 * KB, 6 * MB, 72 * MB):
        assert put(q, "freund", size, lim, {"freund"})
        q.pop("freund")


def test_photo_reaches_connected_friend_even_after_a_flood_of_small_ones():
    lim, q = Limits(), Mailboxes()
    flood(q, lim, sizes=(64 * KB, KB))
    before = q.count
    assert q.big == 0 and q.bytes * 16 > lim.queue_total_bytes * 14
    for i in range(5):
        # Auch wenn aeltere liegen bleiben: Sie weichen, Kleines nicht.
        assert put(q, "freund", 72 * MB, lim, {"freund"}, NOW + i)
        q["weg"] = q.pop("freund")
    assert q.count == before + 1


def test_strangers_that_are_connected_lose_their_room_after_minutes():
    lim, q = Limits(), Mailboxes()
    evil = flood(q, lim, {"evil"})
    con = evil | {"freund"}
    assert not put(q, "freund", 6 * MB, lim, con, NOW + 2 * MINUTE)
    assert put(q, "freund", 6 * MB, lim, con, NOW + 3 * MINUTE)


def test_text_is_not_affected_by_the_extra_room():
    lim, q = Limits(), Mailboxes()
    flood(q, lim, {"evil"})
    assert q.bytes > lim.queue_total_bytes
    assert fill(q, lim, 60 * KB) >= 1500  # so viel wie ohne den Zusatz
    assert admit_message(q, "freund", 11 * KB, lim, online=True) is None


def test_small_messages_never_give_way():
    lim, q = Limits(), Mailboxes()
    flood(q, lim, sizes=(64 * KB, KB), now=0)  # Kleines, schon lange da, niemand verbunden
    con = {"freund", "x", "y"}
    assert put(q, "x", 72 * MB, lim, con) and put(q, "y", 72 * MB, lim, con)
    before = q.count, q.bytes
    assert not put(q, "freund", 72 * MB, lim, con)
    assert not put(q, "weg", 72 * MB, lim, con)
    assert (q.count, q.bytes) == before


def test_offline_recipient_displaces_only_what_is_a_day_old():
    lim, q = Limits(), Mailboxes()
    flood(q, lim)
    assert not put(q, "freund", 6 * MB, lim, now=NOW + 23 * 60 * MINUTE)
    assert put(q, "freund", 6 * MB, lim, now=NOW + 24 * 60 * MINUTE)


def test_nothing_is_dropped_if_it_does_not_help():
    lim, q = Limits(), Mailboxes()
    con = flood(q, lim, {"evil"}) | {"freund"}
    q["alt"] = [{"encryptedData": "x" * 100 * KB, "timestamp": 0, "messageId": ""}]
    before = q.bytes, q.count
    assert not put(q, "freund", 72 * MB, lim, con)
    assert (q.bytes, q.count) == before


def test_the_limit_holds_whatever_happens():
    rnd, lim, q = random.Random(2), Limits(queue_total_bytes=16 * MB, queue_transit_bytes=5 * MB), Mailboxes()
    now = NOW
    for _ in range(4000):
        now += rnd.randrange(30_000)
        con = {str(i) for i in range(40) if rnd.random() < 0.5}
        put(q, str(rnd.randrange(40)), rnd.choice((3 * KB, 60 * KB, 100 * KB, MB, 3 * MB)), lim, con, now)
        if rnd.random() < 0.05:
            q.pop(str(rnd.randrange(40)), [])
        # Dazu kommt hoechstens das Viertel fuer Kleines, wenn der Zusatz schon voll ist.
        assert q.big <= 21 * MB and q.bytes <= 25 * MB
        assert q.bytes - q.big <= 16 * MB
        assert q.bytes == sum(msg_size(m) for v in q.values() for m in v)


def test_extra_room_fits_one_full_message():
    assert Limits().max_message_bytes < Limits().queue_transit_bytes


def test_big_message_reaches_connected_phone_over_the_api(setup):
    c = setup("enforce"); a, b, evil = Identity(), Identity(), Identity()
    main.limits = Limits(max_message_bytes=8 * MB, queue_max_bytes=16 * MB, queue_total_bytes=16 * MB, queue_transit_bytes=4 * MB)
    codes = [post(c, evil, "/api/v1/messages", msg(evil, Identity(), "x" * 3 * MB)).status_code for _ in range(6)]
    assert codes == [200] * 4 + [503] * 2
    assert post(c, a, "/api/v1/messages", msg(a, b, "x" * 3 * MB)).status_code == 503
    path = f"/ws/{b.id}"
    with c.websocket_connect(path, headers=b.headers("GET", path, "", b"")) as ws:
        assert ws.receive_json()["status"] == "connected"
        for _ in range(3):
            assert post(c, a, "/api/v1/messages", msg(a, b, "x" * 3 * MB)).status_code == 200
            assert len(ws.receive_json()["encryptedData"]) == 3 * MB


# ---- laufende Uploads

def upload(mw, chunks, headers=()):
    """Ein Upload mit einzeln freigegebenen Stuecken. Gibt (Aufgabe, Antworten) zurueck."""
    got = []

    async def receive():
        body, more, wait = chunks.pop(0) if chunks else (b"", True, 3600)
        await asyncio.sleep(wait)
        return {"type": "http.request", "body": body, "more_body": more}

    async def send(m):
        got.append(m)

    return asyncio.create_task(mw({"type": "http", "method": "POST", "path": "/", "headers": list(headers)}, receive, send)), got


async def reader(scope, receive, send):
    while True:
        m = await receive()
        if m["type"] == "http.disconnect":
            status = 400
            break
        if not m["more_body"]:
            status = 200
            break
    await send({"type": "http.response.start", "status": status, "headers": []})
    await send({"type": "http.response.body", "body": b""})


def middleware(**limits):
    lim = Limits(max_small_bytes=100, **limits)
    return BodyLimitMiddleware(reader, limit_for=lambda s: 10_000, limits_now=lambda: lim)


def test_half_finished_uploads_cannot_use_all_memory():
    async def run():
        mw = middleware(inflight_bytes=5000)
        stuck = [upload(mw, [(b"x" * 2500, True, 0)])[0] for _ in range(2)]
        await asyncio.sleep(0.01)
        assert mw.inflight == 4800
        t, got = upload(mw, [(b"x" * 2500, True, 0), (b"", False, 0)])
        await t
        assert got[0]["status"] == 503 and b"server_full" in got[1]["body"]
        t, got = upload(mw, [(b"x" * 100, False, 0)])
        await t
        assert got[0]["status"] == 200  # Kleines geht immer
        for s in stuck:
            s.cancel()
        await asyncio.gather(*stuck, return_exceptions=True)
        assert mw.inflight == 0
        t, got = upload(mw, [(b"x" * 2500, True, 0), (b"x" * 2500, False, 0)])
        await t
        assert got[0]["status"] == 200 and mw.inflight == 0
    asyncio.run(run())


def test_one_address_cannot_use_all_the_room():
    async def run():
        lim = Limits(max_small_bytes=100, inflight_bytes=9000, inflight_address_bytes=4000)
        who = ["a"]
        mw = BodyLimitMiddleware(reader, limit_for=lambda s: 10_000, limits_now=lambda: lim, address_of=lambda s: who[0])

        async def send(address, size):
            who[0] = address
            t, got = upload(mw, [(b"x" * size, True, 0), (b"", False, 0)])
            await t
            return got[0]["status"]

        stuck = upload(mw, [(b"x" * 2500, True, 0)])[0]
        await asyncio.sleep(0.01)
        assert await send("a", 2500) == 503
        assert await send("a", 100) == 200  # Kleines geht immer
        assert await send("a", 1500) == 200  # was noch Platz hat, auch
        assert await send("b", 2500) == 200
        stuck.cancel()
        await asyncio.gather(stuck, return_exceptions=True)
        assert mw.inflight == 0 and not mw.per_address
        assert await send("a", 2500) == 200
    asyncio.run(run())


def test_one_address_may_always_send_one_full_message():
    assert Limits().max_message_bytes < Limits().inflight_address_bytes < Limits().inflight_bytes


def test_stalled_uploads_give_way(monkeypatch):
    monkeypatch.setattr(size_limits, "SPEED_SECONDS", 0.2)
    monkeypatch.setattr(size_limits, "SLOW_BYTES_PER_SECOND", 1000)

    async def run():
        lim = Limits(max_small_bytes=100, inflight_bytes=5000, inflight_tor_bytes=5000)
        mw = BodyLimitMiddleware(reader, limit_for=lambda s: 10_000, limits_now=lambda: lim, address_of=lambda s: size_limits.TOR)
        stuck = [upload(mw, [(b"x" * 2500, True, 0)]) for _ in range(2)]
        await asyncio.sleep(0.05)
        t, got = upload(mw, [(b"x" * 2500, False, 0)])
        await t
        assert got[0]["status"] == 503  # laufen noch nicht lange genug
        await asyncio.sleep(0.25)
        t, got = upload(mw, [(b"x" * 2500, False, 0)])
        await t
        assert got[0]["status"] == 200
        await asyncio.sleep(0.01)
        done = [s for s in stuck if s[0].done()]
        assert len(done) == 1 and done[0][1][0]["status"] == 503  # nur einer, und er hoert sofort auf
        assert mw.inflight == 2400 == mw.per_address[size_limits.TOR]
        for s, _ in stuck:
            s.cancel()
        await asyncio.gather(*(s for s, _ in stuck), return_exceptions=True)
        assert mw.inflight == 0 and not mw.per_address and not mw.running
    asyncio.run(run())


def test_moving_uploads_never_give_way(monkeypatch):
    monkeypatch.setattr(size_limits, "SPEED_SECONDS", 0.2)
    monkeypatch.setattr(size_limits, "SLOW_BYTES_PER_SECOND", 1000)

    async def run():
        mw = middleware(inflight_bytes=5000)
        moving = [upload(mw, [(b"x" * 1500, True, 0)] + [(b"x" * 100, True, 0.04) for _ in range(9)] + [(b"", False, 0)]) for _ in range(2)]
        await asyncio.sleep(0.3)
        t, got = upload(mw, [(b"x" * 4000, False, 0)])
        await t
        assert got[0]["status"] == 503
        await asyncio.gather(*(m for m, _ in moving))
        assert [g[0]["status"] for _, g in moving] == [200, 200] and mw.inflight == 0
    asyncio.run(run())


def test_stalled_upload_elsewhere_gives_way_only_if_all_room_is_gone(monkeypatch):
    monkeypatch.setattr(size_limits, "SPEED_SECONDS", 0.1)

    async def run():
        lim = Limits(max_small_bytes=100, inflight_bytes=5000, inflight_address_bytes=3000)
        who = ["a"]
        mw = BodyLimitMiddleware(reader, limit_for=lambda s: 10_000, limits_now=lambda: lim, address_of=lambda s: who[0])
        a = upload(mw, [(b"x" * 2600, True, 0)]); await asyncio.sleep(0)
        who[0] = "b"
        b = upload(mw, [(b"x" * 1600, True, 0)]); await asyncio.sleep(0.15)
        t, got = upload(mw, [(b"x" * 1700, False, 0)])
        await t
        # b hat noch genug eigenen Platz, zusammen fehlen aber 600: der eigene stehende geht zuerst.
        assert got[0]["status"] == 200
        await asyncio.sleep(0.01)
        assert b[0].done() and not a[0].done()
        a[0].cancel()
        await asyncio.gather(a[0], return_exceptions=True)
        assert mw.inflight == 0 and not mw.per_address
    asyncio.run(run())


def test_tor_has_its_own_limit_and_the_same_name_as_in_calls():
    import calls
    lim = Limits()
    assert calls.ONION == size_limits.TOR
    assert lim.max_message_bytes < lim.inflight_tor_bytes < lim.inflight_bytes
    assert lim.inflight_tor_bytes + lim.inflight_address_bytes <= lim.inflight_bytes  # ein Anschluss kann Tor nichts wegnehmen


@pytest.mark.parametrize("idle,total,chunks", [
    (0.05, 10, [(b"x" * 500, True, 0)]),                      # bleibt stehen
    (10, 0.1, [(b"x" * 10, True, 0.03) for _ in range(50)]),  # troepfelt
])
def test_stalled_upload_is_ended(monkeypatch, idle, total, chunks):
    monkeypatch.setattr(size_limits, "UPLOAD_IDLE_SECONDS", idle)
    monkeypatch.setattr(size_limits, "UPLOAD_MAX_SECONDS", total)

    async def run():
        mw = middleware()
        t, got = upload(mw, list(chunks))
        await asyncio.wait_for(t, 2)
        assert got[0]["status"] == 408 and mw.inflight == 0
    asyncio.run(run())


# ---- Anmeldung

def test_full_nonce_list_does_not_lock_anyone_out(setup, monkeypatch):
    monkeypatch.setattr(auth_module, "MAX_NONCES", 5)
    c = setup("enforce"); a, b = Identity(), Identity()
    for i in range(12):
        assert post(c, a, "/api/v1/messages", msg(a, b, str(i))).status_code == 200
        assert len(main.auth.nonces) <= 5


def test_replay_is_still_refused_when_the_list_is_full(monkeypatch):
    import json
    monkeypatch.setattr(auth_module, "MAX_NONCES", 5)
    a = auth_module.Authenticator("enforce", HOST)
    who = Identity()
    for i in range(10):
        body = json.dumps({"n": i}).encode()
        h = who.headers("POST", "/x", "", body)
        assert a.verify("POST", "/x", "", h, body).ok
        assert a.verify("POST", "/x", "", h, body).reason == "replay"


def test_expired_nonces_are_dropped():
    now = {"t": 1_000_000.0}
    a = auth_module.Authenticator("enforce", HOST, clock=lambda: now["t"])
    a.nonces.update({f"{i:032x}": now["t"] + i for i in range(100)})
    now["t"] += 50
    a._prune(now["t"])
    assert len(a.nonces) == 49


@pytest.mark.parametrize("value,mode", [(None, "enforce"), ("", "enforce"), ("enforc", "enforce"), ("ENFORCE", "enforce"),
                                        ("observe", "observe"), (" Observe ", "observe")])
def test_only_observe_switches_the_check_off(monkeypatch, value, mode):
    monkeypatch.delenv("AEROX_AUTH_MODE", raising=False)
    if value is not None:
        monkeypatch.setenv("AEROX_AUTH_MODE", value)
    assert auth_module.Authenticator.from_env().mode == mode
