//! The window of FastVault. Everything but the Windows part runs and is
//! tested anywhere.
#![cfg_attr(not(windows), forbid(unsafe_code))]

pub mod app;
pub mod by_hand;
pub mod form;
pub mod lanes;
pub mod lent;
pub mod menu;
pub mod pages;
pub mod settings;
pub mod suggest;
pub mod typed;
pub mod view;
#[cfg(windows)]
pub mod win;
pub mod words;
