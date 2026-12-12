//! The bitrate limit of the remote description (`b=TIAS` / `b=AS`, RFC 9429 section 5.10) as
//! the upper bound of the congestion controller's estimate.
//!
//! Re-exported from `rtci-interceptor` so the concrete default chain and peer-connection
//! configuration share the exact same type.

pub use interceptor::REMOTE_BITRATE_LIMIT_SLOT;
pub use interceptor::RemoteBitrateLimit;
pub use interceptor::RemoteBitrateLimitInterceptor;
