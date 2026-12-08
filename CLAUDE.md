# Goose3: notes for agents and contributors

- **This repository is public.** Never commit keys, tokens, webhook links, hosting deployment hostnames or ids,
  private working paths or chat links, or e-mail addresses. `tools/repo_policy.py` (CI job "Repository policy")
  checks this on every push; it also checks that the wallet makes no sound (no audio code, files or libraries).
- **Chain rules (consensus)** change only with the maintainer's approval and a block height. The Rust code in
  `node/` and the Python reference in `chain3/` must agree on every vector in `spec/vectors`.
- **Ask the maintainer first** for: releases and tags, launch values (first block time, chain id, launch keys),
  anything touching funds, keys or secrets, CI workflows and branch protection (a PR never weakens its own checks),
  dependency and lockfile bumps, and build or packaging scripts.
- **The wallet never censors:** it never blacklists or blocks an address or a send. Its first goal is to be small,
  private and provably trustworthy.
- **GPU science belongs to the person:** the wallet never turns science back on after it is switched off or paused,
  and quitting the wallet stops the science client.
- Words: "mining", "science vault", "goose pool" (the GPU science side; CPU mining is "RandomX", never "goose pool"). Keep the wallet UI minimal.
- Every crate and the wallet app share one version; the wallet's is in `node/crates/goose-wallet-app/Cargo.toml`.
- **GitHub flow:** follow `.claude/skills/goosecoin-repo-flow/SKILL.md` (issue first, `type/issue-words` branch, one
  small PR on main, second-model review, squash merge, version bumped only in a release PR). Run its read-only
  `health.py` at the start of a session and report what it finds.
