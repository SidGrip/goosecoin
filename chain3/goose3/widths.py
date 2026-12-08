"""Width discipline (01 §1). Python integers do not overflow, so the limits the rulebook states
are written down here and checked where a value is stored or multiplied. A later port to a
fixed-width language can take the numbers from this file."""
from .errors import WidthError

U8, U16, U32, U64 = (1 << 8) - 1, (1 << 16) - 1, (1 << 32) - 1, (1 << 64) - 1
U128 = (1 << 128) - 1
I63 = (1 << 63) - 1          # largest `milli` (01 §6.2)


def u64(x):
    """Stored quantities (balances, counters, heights, tranche fields) are u64 (05 §1)."""
    if x < 0 or x > U64:
        raise WidthError(f"{x} does not fit in u64")
    return x


def u128(x):
    """Products that need more than 64 bits (03 §2.4, §4.1, 08 §6.1) must fit in 128 bits."""
    if x < 0 or x > U128:
        raise WidthError(f"{x} does not fit in u128")
    return x


# Where the rulebook says a rule needs more than 64 bits, and how many bits that rule needs at the
# bounds of 06 §1 (goosecoin-3 values). tests/test_widths.py recomputes these from the parameters.
# name: (rule, bound on the product in bits)
WIDE_RULES = {
    "pile part pile.pool * (pile.days - 1)": ("08 §6.1", 128),
    "pool share budget * gain": ("03 §2.4", 128),
    "vault set-aside budget * gain": ("03 §2.5", 128),
    "sum of gains": ("03 §2.3", 128),
    "reward share miners_total * weight": ("03 §4.1", 128),
    "science drip orig * (D + 4 * n)": ("03 §4.3", 128),
    "vault drip gross * min(VAULT_DRIP_BLOCKS, ...)": ("03 §4.8", 128),
    "sum of split weights W": ("03 §4.1", 64),
    "difficulty product avg * span": ("04 §2", 512),
    "chain work": ("04 §4", 320),
}
