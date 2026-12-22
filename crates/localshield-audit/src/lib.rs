//! # localshield-audit
//!
//! Implements `localshield_core::AuditSink`: append-only JSONL with SHA-256 hash chain
//! (ADR-006), `audit verify` and JSON/CSV/Markdown export.
//!
//! **Status:** scaffold from P0.2 — implementation is work package **P1.5 / P2.4**
//! (see `HANDOFF.md` §6 / §9). Implement strictly against the traits in
//! `localshield-core` and the invariants in `HANDOFF.md` §2.

// Keeps the workspace link to `localshield-core` checked while this crate is scaffolded.
use localshield_core as _;
