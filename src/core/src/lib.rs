// SPDX-License-Identifier: GPL-2.0
#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

pub mod cc;
pub mod entry;
pub mod fec;
pub mod flow;
pub mod fq;
pub mod gf;
pub mod rx;
pub mod sys;
pub mod tx;
pub mod util;
pub mod wire;

#[cfg(test)]
mod mock;
#[cfg(test)]
mod sim;

