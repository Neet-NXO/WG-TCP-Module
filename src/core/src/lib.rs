// SPDX-License-Identifier: GPL-2.0
#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

pub mod cc;
pub mod util;
pub mod wire;

#[cfg(test)]
mod sim;
