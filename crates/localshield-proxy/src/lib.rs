//! # localshield-proxy
//!
//! HTTP proxy bound to `127.0.0.1` by default; protocol adapters for Anthropic
//! `/v1/messages` and OpenAI `/v1/chat/completions` + `/v1/responses` covering all 5 gates.
//!
//! **Status:** scaffold from P0.2 — implementation is work package **P1.3**
//! (see `HANDOFF.md` §6 / §9). Implement strictly against the traits in
//! `localshield-core` and the invariants in `HANDOFF.md` §2.

// Keeps the workspace link to `localshield-core` checked while this crate is scaffolded.
use localshield_core as _;
