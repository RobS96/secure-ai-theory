//! # Secure AI Theory
//!
//! A read-only posture checker for the three-layer Secure AI model:
//!
//! - **core** (American English): governance, identity, data and platform
//!   protection for systems that build or use AI;
//! - **overlay** (Oxford English): bot protection at the edge and guardrails
//!   for large language models and agents;
//! - **underlay** (Cambridge English): the cryptography and mathematics
//!   underneath, including CNSA 2.0 and post-quantum migration.
//!
//! Each layer also argues in its own way ([`model::Reasoning`]): the underlay
//! deductively, the overlay inductively, the core abductively.
//!
//! The library holds the control catalogue ([`catalogue`]), host checks
//! ([`checks`]), the web-edge audit ([`site`]), invisible-character
//! screening ([`textscan`]) and the cryptographic self-test ([`selftest`]).
//! Nothing in it changes the machine it runs on.

#![forbid(unsafe_code)]

pub mod catalogue;
pub mod checks;
#[doc(hidden)]
pub mod fuzzing;
pub mod json;
pub mod model;
pub mod probe;
pub mod report;
pub mod sarif;
pub mod selftest;
pub mod site;
pub mod textscan;
