"""Anrufe ueber den Server: verbindet genau die zwei mit derselben Raumnummer und reicht nur ganze Pakete durch."""
import os
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import calls
import main

URL = "/api/v1/call"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "call_relay", calls.CallRelay())
    with TestClient(main.app) as c:
        yield c


def frame(n):
    return bytes([n]) * calls.FRAME


def join(ws, role, token):
    ws.send_bytes(bytes([role]) + token)


def closed(ws):
    with pytest.raises(WebSocketDisconnect):
        ws.receive_bytes()


def until(ok):
    end = time.time() + 5
    while not ok():
        assert time.time() < end
        time.sleep(0.01)


def empty():
    r = main.call_relay
    return r.count == 0 and not r.waiting and not r.per_address


def test_both_directions_and_nothing_left(client):
    t = os.urandom(32)
    with client.websocket_connect(URL, headers={"x-forwarded-for": "1.2.3.4"}) as a, client.websocket_connect(URL) as b:
        join(a, calls.HOST, t)
        join(b, calls.GUEST, t)
        for i in range(50):
            b.send_bytes(frame(i))
            assert a.receive_bytes() == frame(i)
            a.send_bytes(frame(i + 100))
            assert b.receive_bytes() == frame(i + 100)
        assert not main.call_relay.waiting
        assert main.call_relay.per_address == {"1.2.3.4": 1}
        a.close()
        closed(b)
    until(empty)


def test_guest_may_come_first_and_send_at_once(client):
    t = os.urandom(32)
    with client.websocket_connect(URL) as b, client.websocket_connect(URL) as a:
        join(b, calls.GUEST, t)
        b.send_bytes(frame(7))
        until(lambda: main.call_relay.waiting)
        join(a, calls.HOST, t)
        assert a.receive_bytes() == frame(7)


def test_other_room_and_same_role_do_not_meet(client, monkeypatch):
    monkeypatch.setattr(calls, "GUEST_WAIT_SECONDS", 0.3)
    t = os.urandom(32)
    with client.websocket_connect(URL) as a, client.websocket_connect(URL) as a2, client.websocket_connect(URL) as b:
        join(a, calls.HOST, t)
        join(a2, calls.HOST, t)
        join(b, calls.GUEST, os.urandom(32))
        b.send_bytes(frame(1))
        closed(b)
        assert len(main.call_relay.waiting[t]) == 2


def test_newest_host_is_taken(client):
    t = os.urandom(32)
    with client.websocket_connect(URL) as old, client.websocket_connect(URL) as new, client.websocket_connect(URL) as b:
        join(old, calls.HOST, t)
        until(lambda: main.call_relay.waiting)
        join(new, calls.HOST, t)
        until(lambda: len(main.call_relay.waiting[t]) == 2)
        join(b, calls.GUEST, t)
        b.send_bytes(frame(3))
        assert new.receive_bytes() == frame(3)
        assert len(main.call_relay.waiting[t]) == 1


def test_third_party_cannot_join_a_running_pair(client, monkeypatch):
    monkeypatch.setattr(calls, "GUEST_WAIT_SECONDS", 0.3)
    t = os.urandom(32)
    with client.websocket_connect(URL) as a, client.websocket_connect(URL) as b, client.websocket_connect(URL) as c:
        join(a, calls.HOST, t)
        join(b, calls.GUEST, t)
        b.send_bytes(frame(1))
        assert a.receive_bytes() == frame(1)
        join(c, calls.GUEST, t)
        c.send_bytes(frame(9))
        closed(c)
        b.send_bytes(frame(2))
        assert a.receive_bytes() == frame(2)


@pytest.mark.parametrize("hello", [b"", b"\x02" + bytes(32), b"\x00" + bytes(31), b"\x01" + bytes(33), bytes(300)])
def test_bad_hello_is_closed(client, hello):
    with client.websocket_connect(URL) as a:
        a.send_bytes(hello)
        closed(a)
    until(empty)


def test_text_and_wrong_size_end_the_pair(client):
    for bad in ("text", 299, 301, 5000):
        t = os.urandom(32)
        with client.websocket_connect(URL) as a, client.websocket_connect(URL) as b:
            join(a, calls.HOST, t)
            join(b, calls.GUEST, t)
            b.send_bytes(frame(1))
            a.receive_bytes()
            b.send_text("x") if bad == "text" else b.send_bytes(bytes(bad))
            closed(a)
    until(empty)


def test_host_sending_before_anyone_is_there_is_closed(client):
    with client.websocket_connect(URL) as a:
        join(a, calls.HOST, os.urandom(32))
        a.send_bytes(frame(1))
        closed(a)


def test_timeouts(client, monkeypatch):
    for name in ("HELLO_SECONDS", "HOST_WAIT_SECONDS", "IDLE_SECONDS"):
        monkeypatch.setattr(calls, name, 0.2)
    with client.websocket_connect(URL) as a:
        closed(a)
    with client.websocket_connect(URL) as a:
        join(a, calls.HOST, os.urandom(32))
        closed(a)
    until(empty)


def test_limits(client, monkeypatch):
    monkeypatch.setattr(calls, "MAX_PER_ADDRESS", 2)
    monkeypatch.setattr(calls, "MAX_CONNECTIONS", 3)
    h = {"x-forwarded-for": "9.9.9.9, 1.2.3.4"}
    with client.websocket_connect(URL, headers=h), client.websocket_connect(URL, headers=h):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(URL, headers=h):
                pass
        with client.websocket_connect(URL, headers={"x-forwarded-for": "5.6.7.8"}):
            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect(URL):
                    pass
    until(empty)


def test_flood_is_dropped_not_forwarded(client, monkeypatch):
    monkeypatch.setattr(calls, "BURST", 10.0)
    monkeypatch.setattr(calls, "RATE_PER_SECOND", 0.0)
    t = os.urandom(32)
    with client.websocket_connect(URL) as a, client.websocket_connect(URL) as b:
        join(a, calls.HOST, t)
        join(b, calls.GUEST, t)
        for i in range(60):
            b.send_bytes(frame(i))
        b.close()
        got = []
        with pytest.raises(WebSocketDisconnect):
            while True:
                got.append(a.receive_bytes())
        assert got == [frame(i) for i in range(10)]


def test_not_over_the_onion_service(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(URL, headers={"host": "a" * 56 + ".onion"}):
            pass


def test_address():
    assert calls.client_address({"x-forwarded-for": "1.1.1.1, 2.2.2.2"}) == "2.2.2.2"
    assert calls.client_address({"x-forwarded-for": "2001:db8:1:2:3::4"}) == "2001:db8:1:2::/64"
    assert calls.client_address({}) is None
    assert calls.client_address({"x-forwarded-for": "unsinn"}) is None


def test_nothing_from_the_onion_service_is_believed(client, monkeypatch):
    """Ueber Tor steht kein Caddy davor: Host und X-Forwarded-For sind frei erfunden."""
    def scope(peer, forwarded):
        return {"client": (peer, 1), "headers": [(b"x-forwarded-for", forwarded)]}
    assert calls.caller(scope("10.231.77.3", b"1.2.3.4")) == calls.ONION
    assert calls.caller(scope("172.18.0.1", b"9.9.9.9, 1.2.3.4")) == "1.2.3.4"
    assert calls.caller({"client": None, "headers": []}) is None
    monkeypatch.setattr(calls, "ONION_PEER", "testclient")
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(URL, headers={"host": "trivor.devteck.de", "x-forwarded-for": "1.2.3.4"}):
            pass
