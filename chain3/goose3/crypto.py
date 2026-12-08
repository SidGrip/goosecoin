"""01 §3 and §4: ML-DSA-44 through ctypes, over the project's shim (node/crates/goose-ffi/c).

Build the library once with chain3/native/build.sh. The shim signs and verifies with the internal
API and an explicit prefix 0x00 || len(ctx) || ctx (pure ML-DSA, FIPS 204)."""
import ctypes
import hashlib
import os

from .hashing import address_of

PK_BYTES, SK_BYTES, SIG_BYTES, SEED_BYTES = 1312, 2560, 2420, 32

_HERE = os.path.dirname(os.path.abspath(__file__))
LIB_PATH = os.path.join(_HERE, "..", "native", "build", "libgoose_mldsa44.so")

_lib = None


def _load():
    global _lib
    if _lib is not None:
        return _lib
    path = os.path.normpath(LIB_PATH)
    if not os.path.exists(path):
        raise OSError(f"{path} not found: run chain3/native/build.sh")
    lib = ctypes.CDLL(path)
    vp, sz = ctypes.c_char_p, ctypes.c_size_t
    lib.goose_mldsa44_sizes.argtypes = [ctypes.POINTER(sz)]
    lib.goose_mldsa44_sizes.restype = ctypes.c_int
    lib.goose_mldsa44_keypair.argtypes = [vp, vp, vp]
    lib.goose_mldsa44_keypair.restype = ctypes.c_int
    lib.goose_mldsa44_sign.argtypes = [vp, vp, sz, vp, sz, vp, vp]
    lib.goose_mldsa44_sign.restype = ctypes.c_int
    lib.goose_mldsa44_verify.argtypes = [vp, vp, sz, vp, sz, vp]
    lib.goose_mldsa44_verify.restype = ctypes.c_int
    sizes = (sz * 4)()
    lib.goose_mldsa44_sizes(sizes)
    if tuple(sizes) != (PK_BYTES, SK_BYTES, SIG_BYTES, SEED_BYTES):
        raise OSError("the ML-DSA-44 library reports unexpected sizes")
    _lib = lib
    return lib


def _prefix(ctx):
    if len(ctx) > 255:
        raise ValueError("ML-DSA context longer than 255 bytes")
    return b"\x00" + bytes([len(ctx)]) + ctx


def keypair_from_seed(seed):
    """FIPS 204 ML-DSA.KeyGen_internal(xi)."""
    if len(seed) != SEED_BYTES:
        raise ValueError("seed must be 32 bytes")
    lib = _load()
    pk, sk = ctypes.create_string_buffer(PK_BYTES), ctypes.create_string_buffer(SK_BYTES)
    if lib.goose_mldsa44_keypair(pk, sk, seed) != 0:
        raise OSError("key generation failed")
    return pk.raw, sk.raw


def wallet_keys(secret):
    """01 §4 wallet key derivation: xi = SHA3-256("goosecoin|mldsa44|" || secret). Returns (pk, sk)."""
    if len(secret) != 32:
        raise ValueError("a wallet secret is 32 bytes")
    return keypair_from_seed(hashlib.sha3_256(b"goosecoin|mldsa44|" + secret).digest())


def sign(sk, msg, ctx, rnd=bytes(32)):
    """Signature over msg with context ctx. rnd is the 32 'random' bytes; zero gives the
    reproducible signature the test vectors use (01 §4)."""
    if len(sk) != SK_BYTES or len(rnd) != 32:
        raise ValueError("bad key or rnd length")
    lib = _load()
    pre = _prefix(ctx)
    sig = ctypes.create_string_buffer(SIG_BYTES)
    if lib.goose_mldsa44_sign(sig, msg, len(msg), pre, len(pre), rnd, sk) != 0:
        raise OSError("signing failed")
    return sig.raw


def verify(pk, msg, ctx, sig):
    """ML-DSA.Verify of FIPS 204 with message msg and context ctx. Wrong lengths are False."""
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES or len(ctx) > 255:
        return False
    lib = _load()
    pre = _prefix(ctx)
    return lib.goose_mldsa44_verify(sig, msg, len(msg), pre, len(pre), pk) == 0


def address_from_secret(secret):
    return address_of(wallet_keys(secret)[0])


def ctx_tx(net_id):
    return net_id.encode("ascii") + b"/tx"


def ctx_admin(net_id):
    return net_id.encode("ascii") + b"/admin"
