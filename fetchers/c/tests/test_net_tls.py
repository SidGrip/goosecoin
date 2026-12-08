"""Fetcher C's HTTP client: an https URL is TLS with a checked certificate, never clear text."""
import asyncio
import socket

import pytest

from fetchers.c import net


def _plain_listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(5)
    return srv


def test_https_to_a_plain_listener_sends_no_clear_text_request():
    srv = _plain_listener()
    port = srv.getsockname()[1]
    seen = []

    async def go():
        loop = asyncio.get_running_loop()

        def serve():
            try:
                c, _ = srv.accept()
                c.settimeout(2)
                try:
                    seen.append(c.recv(64))
                except OSError:
                    pass
                c.close()
            except OSError:
                pass

        t = loop.run_in_executor(None, serve)
        with pytest.raises(Exception):
            await net.http("GET", "https://127.0.0.1:%d/stats/tables.xml" % port, timeout=3)
        await t

    asyncio.run(go())
    srv.close()
    # what arrives is a TLS hello (starts with byte 0x16), never "GET "
    assert not any(b.startswith(b"GET ") for b in seen)


def test_other_schemes_are_refused():
    with pytest.raises(ValueError):
        asyncio.run(net.http("GET", "ftp://example.com/x"))
