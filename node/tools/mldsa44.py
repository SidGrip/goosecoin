"""ML-DSA-44 (FIPS 204) for the release tools, through ctypes over the project's shim
(node/crates/goose-ffi/c/goose_mldsa44.c), the same C code the wallet verifies with.

Build the library once with chain3/native/build.sh (it checks the pinned mldsa-native source). Pure ML-DSA:
the shim signs and verifies with the internal API and the prefix 0x00 || len(ctx) || ctx. A key is made from a
32-byte seed with no extra hashing (ML-DSA.KeyGen_internal), so the release key file is that seed in hex.
Standard library only."""
import ctypes
import os

PK_BYTES, SK_BYTES, SIG_BYTES, SEED_BYTES = 1312, 2560, 2420, 32
LIB_PATH = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "chain3", "native",
                                         "build", "libgoose_mldsa44.so"))
_lib = None


def _load():
    global _lib
    if _lib is None:
        if not os.path.exists(LIB_PATH):
            raise OSError(f"{LIB_PATH} not found: run chain3/native/build.sh first")
        lib = ctypes.CDLL(LIB_PATH)
        p, n = ctypes.c_char_p, ctypes.c_size_t
        lib.goose_mldsa44_sizes.argtypes, lib.goose_mldsa44_sizes.restype = [ctypes.POINTER(n)], ctypes.c_int
        lib.goose_mldsa44_keypair.argtypes, lib.goose_mldsa44_keypair.restype = [p, p, p], ctypes.c_int
        lib.goose_mldsa44_sign.argtypes, lib.goose_mldsa44_sign.restype = [p, p, n, p, n, p, p], ctypes.c_int
        lib.goose_mldsa44_verify.argtypes, lib.goose_mldsa44_verify.restype = [p, p, n, p, n, p], ctypes.c_int
        sizes = (n * 4)()
        lib.goose_mldsa44_sizes(sizes)
        if tuple(sizes) != (PK_BYTES, SK_BYTES, SIG_BYTES, SEED_BYTES):
            raise OSError("the ML-DSA-44 library reports unexpected sizes")
        _lib = lib
    return _lib


def _prefix(ctx):
    if len(ctx) > 255:
        raise ValueError("ML-DSA context longer than 255 bytes")
    return b"\x00" + bytes([len(ctx)]) + ctx


def keypair(seed):
    """(public key, secret key) of a 32-byte seed: ML-DSA.KeyGen_internal(seed)."""
    if len(seed) != SEED_BYTES:
        raise ValueError("a key seed is 32 bytes")
    pk, sk = ctypes.create_string_buffer(PK_BYTES), ctypes.create_string_buffer(SK_BYTES)
    if _load().goose_mldsa44_keypair(pk, sk, seed) != 0:
        raise OSError("key generation failed")
    return pk.raw, sk.raw


def public_key(seed):
    return keypair(seed)[0]


def sign(seed, msg, ctx, rnd=None):
    """A signature over msg under ctx with the key of `seed`. rnd: 32 bytes of hedging randomness (fresh random
    bytes when None; tests pass zeros for signatures that are the same every run)."""
    rnd = os.urandom(32) if rnd is None else rnd
    if len(rnd) != 32:
        raise ValueError("rnd is 32 bytes")
    _, sk = keypair(seed)
    pre = _prefix(ctx)
    sig = ctypes.create_string_buffer(SIG_BYTES)
    if _load().goose_mldsa44_sign(sig, msg, len(msg), pre, len(pre), rnd, sk) != 0:
        raise OSError("signing failed")
    return sig.raw


def verify(pk, msg, ctx, sig):
    """True only for a valid signature; wrong lengths are False."""
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES or len(ctx) > 255:
        return False
    pre = _prefix(ctx)
    return _load().goose_mldsa44_verify(sig, msg, len(msg), pre, len(pre), pk) == 0
