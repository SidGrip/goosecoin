import threading
import pytest

from harness import call, start


@pytest.fixture
def node():
    n = start()
    yield n
    n.stop()
    assert not [t for t in threading.enumerate() if t.name.startswith(("http-", "core-thread"))]


def test_info_and_headers_of_every_answer(node):
    st, hd, body = call(node.port, "GET", "/p2p/info")
    assert st == 200 and body["ok"] and body["proto"] == 1 and body["net_id"] == node.params.NET_ID
    assert body["height"] == str(node.params.GENESIS_HEIGHT) and body["chain_id"] == node.params.CHAIN_ID.hex()
    assert hd["content-type"] == "application/json" and hd["cache-control"] == "no-store"
    assert hd["x-content-type-options"] == "nosniff" and "access-control-allow-origin" not in hd


def test_cors_only_on_api_reads(node):
    st, hd, body = call(node.port, "GET", "/api/status")
    assert st == 200 and hd["access-control-allow-origin"] == "*"
    st, hd, body = call(node.port, "GET", "/p2p/info")
    assert "access-control-allow-origin" not in hd
    st, hd, body = call(node.port, "POST", "/api/tx", {"tx": "00"})
    assert "access-control-allow-origin" not in hd


def test_unknown_call_and_method(node):
    st, hd, body = call(node.port, "GET", "/nothing")
    assert st == 404 and body["error"] == "not_found" and body["ok"] is False
    st, hd, body = call(node.port, "POST", "/p2p/info", {})
    assert st == 400 and body["error"] == "bad_request"


def test_not_public_answers_no_p2p():
    n = start(public=False)
    try:
        st, hd, body = call(n.port, "GET", "/p2p/info")
        assert st == 404
        st, hd, body = call(n.port, "GET", "/api/status")
        assert st == 200
    finally:
        n.stop()
