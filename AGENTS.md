# embergard-site (embergard.nl)

## Memory architecture
Agent context is embedded here; canonical cross-repo ledger lives in the
C-CDE workspace repo (memory/ + MEMORY.md). Sibling working clones of other
remotes (embergard.app worker, embergard.app-legal) must not write their
context into this file — each leaf keeps its own AGENTS.md or a README note
scoped to its own purpose.

## Purpose
embergard.nl marketing/information site for Embergard — on-device Android
security suite. Deploys by push (git-hosted site).

## Conventions
- Content-only changes; no worker routes or backend logic lives here
- Brand: Embergard, on-device, zero-cloud phrasing (see index.html hero)
