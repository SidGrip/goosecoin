"""goosenode.net: the part of the node that talks to peers, wallets and its operator.

It calls the node core (`goosenode.Core`) through one thread (`jobs`) and holds no key.
Plain standard library, threads with fixed counts."""
