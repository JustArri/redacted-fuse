//! A FUSE filesystem that exposes a directory read-only, hides and redacts
//! selected paths and code blocks, and logs every access.
//!
//! - [`Mount`] validates paths and runs the filesystem until unmounted.
//! - [`unmount`] stops a running mount.
//! - [`Config`] / [`Policy`] describe what is hidden and redacted.
//! - [`PassthroughFs`] is the `fuser::Filesystem` implementation itself.

pub mod fs;
mod mount;
pub mod policy;
pub mod redact;

pub use fs::PassthroughFs;
pub use mount::{Access, Mount, mount_holders, unmount};
pub use policy::{Config, Policy};
