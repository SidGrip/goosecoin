import pytest

from goose3 import crypto, records
from goose3.hashing import address_of
from goose3.params import params_for_test, POOL
from goose3.records import (Keep, Request, RecordError, decode_keep, decode_request, sign_keep, sign_request,
                            verify_keep, verify_request, agreement_counts)

P = params_for_test()


def key(n):
    pk, sk = crypto.wallet_keys(bytes([n]) * 32)
    return pk, sk, address_of(pk)


def test_sizes():
    pk, sk, a = key(1)
    opk, osk, oa = key(2)
    r = sign_request(P, 5, a, 77, pk, sk)
    assert len(r.encode()) == 3_779 == records.REQUEST_LEN
    r2 = sign_request(P, 5, a, 77, pk, sk, old=(opk, osk))
    assert len(r2.encode()) == 7_511 == records.REQUEST_LEN_AGREED
    k = sign_keep(P, 5, oa, 77, opk, osk)
    assert len(k.encode()) == 3_778 == records.KEEP_LEN


def test_exact_bytes_request():
    pk, sk, a = key(1)
    opk, osk, oa = key(2)
    for old in (None, (opk, osk)):
        r = sign_request(P, 5, a, 77, pk, sk, old)
        b = r.encode()
        assert b[0] == 1 and b[1] == 1
        assert b[2:6] == (5).to_bytes(4, "little") and b[6:38] == a and b[38:46] == (77).to_bytes(8, "little")
        assert b[46:46 + 1312] == pk and b[3_778] == (1 if old else 0)
        if old:
            assert b[3_779:3_779 + 1312] == opk
        back = decode_request(b)
        assert back == r and back.encode() == b
        assert verify_request(P, back) == (True, bool(old))


def test_exact_bytes_keep():
    opk, osk, oa = key(2)
    k = sign_keep(P, 9, oa, 1, opk, osk)
    b = k.encode()
    assert b[:46] == k.core and b[46:46 + 1312] == opk and b[46 + 1312:] == k.sig
    back = decode_keep(b)
    assert back == k and back.encode() == b and verify_keep(P, back)


def test_wrong_context_and_address():
    pk, sk, a = key(1)
    opk, osk, oa = key(2)
    r = sign_request(P, 5, a, 77, pk, sk, (opk, osk))
    r.sig = crypto.sign(sk, P.CHAIN_ID + r.core, P.CTX_AGREE)
    assert verify_request(P, r) == (False, True)
    r = sign_request(P, 5, a, 77, pk, sk, (opk, osk))
    r.old_sig = crypto.sign(osk, P.CHAIN_ID + r.core, P.CTX_BIND)
    assert verify_request(P, r) == (True, False)
    r = sign_request(P, 5, oa, 77, pk, sk)           # addr is not A(pk)
    assert verify_request(P, r)[0] is False
    k = sign_keep(P, 5, oa, 1, opk, osk)
    k.sig = crypto.sign(osk, P.CHAIN_ID + k.core, P.CTX_BIND)
    assert not verify_keep(P, k)
    k = sign_keep(P, 5, a, 1, opk, osk)
    assert not verify_keep(P, k)
    k = sign_keep(P, 5, oa, 1, opk, osk)
    k.made += 1
    assert not verify_keep(P, k)


def test_agreement_counts():
    pk, sk, a = key(1)
    opk, osk, oa = key(2)
    r = sign_request(P, 5, a, 77, pk, sk, (opk, osk))
    assert agreement_counts(r, oa)
    assert not agreement_counts(r, a)
    assert not agreement_counts(sign_request(P, 5, a, 77, pk, sk), oa)


def test_layout_rejections():
    pk, sk, a = key(1)
    opk, osk, oa = key(2)
    b = bytearray(sign_request(P, 5, a, 77, pk, sk).encode())
    b2 = bytearray(sign_request(P, 5, a, 77, pk, sk, (opk, osk)).encode())
    def bad(raw):
        with pytest.raises(RecordError):
            decode_request(bytes(raw))
    bad(b[:-1]); bad(b + b"\0"); bad(b2[:-1]); bad(b"")
    for i, v in ((0, 2), (1, 2), (0, 0), (1, 0)):
        x = bytearray(b); x[i] = v; bad(x)
    x = bytearray(b); x[2:6] = bytes(4); bad(x)                       # user_id 0
    x = bytearray(b); x[3_778] = 2; bad(x)
    x = bytearray(b); x[3_778] = 1; bad(x)                            # agreed 1 but short
    x = bytearray(b2); x[3_778] = 0; bad(x)                           # agreed 0 but long
    x = bytearray(b); x[6:38] = POOL; bad(x)                          # reserved
    k = bytearray(sign_keep(P, 5, oa, 1, opk, osk).encode())
    for raw in (k[:-1], k + b"\0", b""):
        with pytest.raises(RecordError):
            decode_keep(bytes(raw))
    x = bytearray(k); x[0] = 2
    with pytest.raises(RecordError):
        decode_keep(bytes(x))
    x = bytearray(k); x[2:6] = bytes(4)
    with pytest.raises(RecordError):
        decode_keep(bytes(x))
