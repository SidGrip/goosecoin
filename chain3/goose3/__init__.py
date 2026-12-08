"""goose3: the goosecoin-3 chain rules, written from spec/ alone.

    from goose3 import apply_block
    new_state = apply_block(params, state, parent, block_bytes)

`apply_block` checks the whole block (02), then applies it (03) to a private copy, then compares the
state root (02 §7.1). It raises goose3.errors.BlockError on any failure and never touches `state`.
"""
from .errors import BlockError, CodecError, NodeFault, ParamError, PendingParent, UnknownParent, WidthError  # noqa: F401
from .params import Params, get_params, params_for_test  # noqa: F401


def __getattr__(name):
    # apply_block lives in block.py, which imports the whole library
    if name in ("apply_block", "apply_block_ex", "decode_block"):
        from . import block
        return getattr(block, name)
    raise AttributeError(name)
