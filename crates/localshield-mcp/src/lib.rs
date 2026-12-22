//! # localshield-mcp
//!
//! `mcp-wrap` stdio wrapper and Streamable-HTTP proxy: rehydrates `tools/call` arguments,
//! scans `tools/call` results (gate 5) and sorts `tools/list` deterministically.
//!
//! **Status:** scaffold from P0.2 — implementation is work package **P2.1**
//! (see `HANDOFF.md` §6 / §9). Implement strictly against the traits in
//! `localshield-core` and the invariants in `HANDOFF.md` §2.

// Keeps the workspace link to `localshield-core` checked while this crate is scaffolded.
use localshield_core as _;
