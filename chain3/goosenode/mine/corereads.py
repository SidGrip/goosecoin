"""The two reads of the core that the pool and the member need, each behind one small function.

They use `core.next_target(parent_id)` and `core.knows(addr)` when the core has them (CORE-Q2, CORE-Q3, LIB-Q2: the
core's builder is adding both) and the reading of `core.tree` and `core.tip.state.accounts` when it has not."""


def next_target(core, parent_id):
    """The target that the node's header chain demands for a block on `parent_id`; None when it does not know it."""
    f = getattr(core, "next_target", None)
    if f is not None:
        return f(parent_id)
    rec = core.tree.get(parent_id)
    return None if rec is None else core.tree.view_of(rec).next_target()


def knows(core, addr, state=None):
    """02 §6.1: the state at the tip holds this address."""
    f = getattr(core, "knows", None)
    if f is not None and state is None:
        return f(addr)
    return addr in (state or core.tip.state).accounts


def knows_parent(core, parent_id):
    return core.header(parent_id) is not None
