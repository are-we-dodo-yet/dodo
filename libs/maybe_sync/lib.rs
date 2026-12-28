// Copyright 2018-2026 the Deno authors. MIT license.

pub use inner::*;

mod inner {
  #![allow(
    clippy::disallowed_types,
    reason = "implementation the rule says to use"
  )]

  pub use core::marker::Send as MaybeSend;
  pub use core::marker::Sync as MaybeSync;
  pub use std::sync::Arc as MaybeArc;
  pub use std::sync::OnceLock as MaybeOnceLock;

  pub type MaybeDashMap<K, V, S = rustc_hash::FxBuildHasher> =
    dashmap::DashMap<K, V, S>;
  pub type MaybeDashSet<T, S = rustc_hash::FxBuildHasher> =
    dashmap::DashSet<T, S>;
}

#[allow(
  clippy::disallowed_types,
  reason = "implementation the rule says to use"
)]
#[inline]
pub fn new_rc<T>(value: T) -> MaybeArc<T> {
  MaybeArc::new(value)
}

#[allow(
  clippy::disallowed_types,
  reason = "implementation the rule says to use"
)]
#[inline]
pub fn new_arc<T>(value: T) -> std::sync::Arc<T> {
  std::sync::Arc::new(value)
}
