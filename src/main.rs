use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use redacted_fuse::policy::{CONFIG_HELP, write_default_config};
use redacted_fuse::{Access, Mount, mount_holders, unmount};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Environment variable holding the log filter, e.g. `debug` or
/// `info,access=trace`. Uses `tracing_subscriber::EnvFilter` syntax.
const LOG_ENV: &str = "REDACTED_FUSE_LOG";

/// Mount SOURCE read-only at MOUNTPOINT, hiding and redacting per --config.
#[derive(Parser)]
#[command(
    version,
    override_usage = "redacted-fuse [OPTIONS] <SOURCE> <MOUNTPOINT>\n       \
                      redacted-fuse --create-default-config <PATH>",
    after_help = "See --help for the config file format.",
    after_long_help = format!(
        "{CONFIG_HELP}\n\n\
         LOGGING: every access is logged to stderr under the \"access\" target.\n\
         Set the filter with {LOG_ENV} (default \"info\"), e.g.:\n\n    \
         {LOG_ENV}=info,access=debug redacted-fuse ..."
    ),
)]
struct Args {
    /// Directory to expose.
    #[arg(required_unless_present = "create_default_config")]
    source: Option<PathBuf>,

    /// Where to mount the read-only view.
    #[arg(required_unless_present = "create_default_config")]
    mountpoint: Option<PathBuf>,

    /// Write a commented default config to PATH and exit (never overwrites).
    /// It hides version control, compiled artifacts, code indexes, editor
    /// swap files and common secret files.
    #[arg(long, value_name = "PATH", exclusive = true)]
    create_default_config: Option<PathBuf>,

    /// TOML file with hide / empty / redact rules and marker settings
    /// (format: see the end of --help).
    #[arg(long, short)]
    config: Option<PathBuf>,

    /// Number of FUSE worker threads.
    #[arg(long, default_value_t = 4)]
    threads: usize,

    /// Also let root use the mount (needed to bind it into a Docker
    /// container). Requires `user_allow_other` in /etc/fuse.conf.
    #[arg(long, conflicts_with = "allow_other")]
    allow_root: bool,

    /// Let every user use the mount. Requires `user_allow_other` in
    /// /etc/fuse.conf. Files are read with the mounting user's rights.
    #[arg(long)]
    allow_other: bool,
}

/// How long to wait after a successful unmount for the session to end
/// before concluding that another mount namespace still holds the mount.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Ctrl+C / SIGTERM handling:
/// - first signal: unmount; if the session hasn't ended after
///   [`SHUTDOWN_GRACE`] (the mount lives on in another mount namespace),
///   report who holds it and exit anyway;
/// - any further signal: one more unmount attempt, then exit immediately.
///
/// Exiting closes the FUSE connection, so remaining copies of the mount
/// fail with "Transport endpoint is not connected" instead of serving files.
fn install_signal_handler(mp: PathBuf, fs_name: String) -> Result<()> {
    let signals = AtomicUsize::new(0);
    ctrlc::set_handler(move || {
        if signals.fetch_add(1, Ordering::SeqCst) > 0 {
            // The mount may have stopped being busy since the first try; if
            // it's already gone this just fails quietly.
            if unmount(&mp).is_err() && is_mounted_here(&mp) {
                warn!(
                    "exiting with the mount still busy; it is left disconnected, \
                     remove it with `fusermount3 -uz {}`",
                    mp.display()
                );
            } else {
                info!("exiting");
            }
            std::process::exit(130);
        }
        info!("signal received, unmounting {mp:?}");
        if let Err(e) = unmount(&mp) {
            warn!(
                "{e:#}. Still serving. Close whatever uses the mount (e.g. a shell \
                 inside it) and press Ctrl+C again to exit."
            );
            return;
        }
        let fs_name = fs_name.clone();
        thread::spawn(move || {
            thread::sleep(SHUTDOWN_GRACE);
            // Still here: the kernel kept the connection because the mount
            // exists elsewhere.
            let holders = mount_holders(&fs_name);
            let who = if holders.is_empty() {
                "a process we can't inspect".to_owned()
            } else {
                holders
                    .iter()
                    .map(|(pid, comm)| format!("{comm}[{pid}]"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            warn!(
                "unmounted here, but the mount is still alive in another mount namespace \
                 (held by {who}; e.g. a sandbox or container started while it was mounted). \
                 Exiting anyway: those processes will now get \"Transport endpoint is not connected\"."
            );
            std::process::exit(0);
        });
    })
    .context("installing signal handler")
}

/// True if `mp` is a mountpoint in our mount namespace.
fn is_mounted_here(mp: &std::path::Path) -> bool {
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let target = mp.to_string_lossy().replace(' ', "\\040");
    info.lines()
        .any(|l| l.split(' ').nth(4) == Some(target.as_str()))
}

fn main() -> Result<()> {
    // Also captures fuser's own `log` records (via tracing-log).
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env(LOG_ENV).unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        // No color escapes when redirected to a file or pipe.
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    let args = Args::parse();

    if let Some(path) = &args.create_default_config {
        write_default_config(path)?;
        println!(
            "Wrote default config to {}.\nEdit it, then mount with: redacted-fuse --config {} SOURCE MOUNTPOINT",
            path.display(),
            path.display()
        );
        return Ok(());
    }

    // clap guarantees both are present when not creating a config.
    let (Some(source), Some(mountpoint)) = (&args.source, &args.mountpoint) else {
        unreachable!("clap enforces SOURCE and MOUNTPOINT");
    };
    let access = if args.allow_other {
        Access::All
    } else if args.allow_root {
        Access::RootAndOwner
    } else {
        Access::Owner
    };
    let mount = Mount::new(source, mountpoint, args.config.as_deref(), args.threads)?
        .with_access(access);

    install_signal_handler(mount.mountpoint().to_owned(), mount.fs_name())?;

    mount.run()
}
