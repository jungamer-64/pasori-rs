//! Control of a Port-400 reader over its USB bulk endpoints.
//!
//! The caller owns device discovery and supplies an exclusive
//! [`Transport`](transport::Transport). A reader opens a Transparent Session
//! for FeliCa packet exchange, ISO-DEP block exchange, and Type V storage reads.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::cast_possible_truncation)]

extern crate alloc;

mod apdu;
pub mod reader;
pub mod transport;
