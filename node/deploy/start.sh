#!/bin/sh
# Starts one Rust node (seed, node or goose pool). Settings come from the service's variables:
#   NET_ID         goosecoin-3 | goosecoin-3-rehearsal | goosecoin-3-test   (required)
#   CHAIN_ID       goosecoin-3 only (required there): the CHAIN_ID published in spec 06 §2. The node
#                  refuses to start unless this program's built-in goosecoin-3 has exactly that id, so a
#                  build without the launch pin, or with another one, never starts a chain.
#   GENESIS_TIME   goosecoin-3-test only (required there): the time of the first block, seconds since
#                  1970, the same on every node. goosecoin-3 and goosecoin-3-rehearsal have their first
#                  time built in, and refuse one changed on purpose, so it is never set for them.
#   NODE_ROLE      seed | node | pool          (required)
#   PEERS          space-separated https://host addresses of other nodes
#   POOL_NAME      the pool's public host name, no scheme or port (pool only)
#   POOL_OPERATOR  the 64-hex address the pool's own share is paid to (pool only)
#   TRUSTED_PROXY  space-separated addresses (IPs, or a range like 100.64.0.0/10) of the hosting platform's
#                  edge, passed as --proxy: only
#                  then is a client's address read from X-Forwarded-For. Without it every client looks
#                  like the edge to the node's limits and bans, so a warning is printed at start.
#   EXTRA_ARGS     anything else for goosenode (e.g. --test-param NAME=N on goosecoin-3-test)
# goosecoin-3 and goosecoin-3-rehearsal mine with RandomX; goosecoin-3-test with the fast test hash.
# The chain's folder is named after its CHAIN_ID, so a rule change starts a new folder by itself and
# the old chain's files are kept, never opened with the wrong rules.
set -eu
: "${NET_ID:?set NET_ID to goosecoin-3, goosecoin-3-rehearsal or goosecoin-3-test}"
: "${NODE_ROLE:?set NODE_ROLE to seed, node or pool}"
BASE="${DATA_DIR:-/data}"
case "$NET_ID" in
  goosecoin-3|goosecoin-3-rehearsal)
    if [ "$NET_ID" = goosecoin-3 ]; then : "${CHAIN_ID:?set CHAIN_ID to goosecoin-3 CHAIN_ID of spec 06 section 2}"; fi
    if [ -n "${GENESIS_TIME:-}" ]; then
      echo "$NET_ID has its first time built in: unset GENESIS_TIME" >&2; exit 2
    fi
    TIME_ARGS="" ;;
  goosecoin-3-test)
    : "${GENESIS_TIME:?set GENESIS_TIME, the same on every node}"
    TIME_ARGS="--genesis-time $GENESIS_TIME" ;;
  *) echo "unknown NET_ID $NET_ID" >&2; exit 2 ;;
esac
# shellcheck disable=SC2086
CID="$(goosenode --net "$NET_ID" --data "$BASE/probe" $TIME_ARGS ${EXTRA_ARGS:-} --chain-id)"
if [ "$NET_ID" = goosecoin-3 ] && [ "$CID" != "$CHAIN_ID" ]; then
  echo "this build's goosecoin-3 is $CID, not CHAIN_ID $CHAIN_ID: refusing to start" >&2; exit 2
fi
DATA="$BASE/rust-chain-$(echo "$CID" | cut -c1-16)/$NODE_ROLE"
echo "$NET_ID chain $CID, folder $DATA"
# shellcheck disable=SC2086
set -- --net "$NET_ID" --data "$DATA" --public --listen "0.0.0.0:${PORT:-8470}" $TIME_ARGS
case "$NODE_ROLE" in
  seed) set -- "$@" --alone ;;
  node) ;;
  pool)
    : "${POOL_NAME:?set POOL_NAME}"; : "${POOL_OPERATOR:?set POOL_OPERATOR}"
    set -- "$@" --pool-name "$POOL_NAME" --pool-operator "$POOL_OPERATOR" ;;
  *) echo "unknown NODE_ROLE $NODE_ROLE" >&2; exit 2 ;;
esac
for p in ${PEERS:-}; do set -- "$@" --peer "$p"; done
for x in ${TRUSTED_PROXY:-}; do set -- "$@" --proxy "$x"; done
case " ${EXTRA_ARGS:-} " in
  *" --proxy "*) ;;
  *) [ -n "${TRUSTED_PROXY:-}" ] || echo "WARNING: no TRUSTED_PROXY and no --proxy: behind a hosting proxy every client looks like one address to the limits and bans" >&2 ;;
esac
# shellcheck disable=SC2086
exec goosenode "$@" ${EXTRA_ARGS:-}
