//! microvm-shim: boots one microVM described by a spec file.
//!
//! libkrun's `krun_start_enter` takes over the calling process, so the shim
//! becomes the VM and exits with the guest workload's exit code. SIGTERM makes
//! libkrun press the guest's GPIO power key. The libkrunfw 5.6.4 kernel has no
//! gpio-keys input driver, so today the guest ignores it and microvmd falls
//! back to SIGKILL after a grace period.
//!
//! The binary must be signed with the `com.apple.security.hypervisor`
//! entitlement (see `entitlements.plist` and `make build`).

use std::os::fd::IntoRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, Ordering};

use anyhow::{Context as _, Result};
use clap::Parser;
use hypervisor::Context;
use microvm_types::VmSpec;

#[derive(Parser)]
#[command(about = "Boots one libkrun microVM; the process becomes the VM")]
struct Args {
    /// VM spec as JSON
    #[arg(long)]
    spec: PathBuf,
    /// libkrun log level, 0 (off) to 5 (trace)
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=5))]
    krun_log_level: u32,
}

static SHUTDOWN_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn request_shutdown(_signal: libc::c_int) {
    let fd = SHUTDOWN_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let one: u64 = 1;
        // SAFETY: write(2) is async-signal-safe and `one` outlives the call.
        let ret = unsafe { libc::write(fd, (&raw const one).cast(), size_of::<u64>()) };
        if ret < 0 {
            const MSG: &[u8] = b"microvm-shim: writing the shutdown eventfd failed\n";
            // SAFETY: write(2) is async-signal-safe and MSG is static.
            unsafe { libc::write(libc::STDERR_FILENO, MSG.as_ptr().cast(), MSG.len()) };
        }
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let raw =
        std::fs::read(&args.spec).with_context(|| format!("reading {}", args.spec.display()))?;
    let spec: VmSpec = serde_json::from_slice(&raw).context("parsing VM spec")?;
    spec.validate().map_err(anyhow::Error::msg)?;

    hypervisor::set_log_level(args.krun_log_level)?;
    let mut ctx = Context::new()?;
    ctx.set_vm_config(spec.cpus, spec.memory_mib)?;
    ctx.set_root(&spec.rootfs)?;
    if !spec.ports.is_empty() {
        ctx.set_port_map(&spec.ports)?;
    }
    if let Some(dir) = &spec.workdir {
        ctx.set_workdir(dir)?;
    }
    ctx.set_exec(&spec.exec, &spec.args, &spec.env)?;
    if let Some(log) = &spec.console_log {
        ctx.set_console_output(log)?;
    }

    // The fd stays open for the life of the process so the signal handler can use it.
    let shutdown = ctx.shutdown_eventfd()?;
    SHUTDOWN_FD.store(shutdown.into_raw_fd(), Ordering::Relaxed);
    let handler = request_shutdown as extern "C" fn(libc::c_int);
    // SAFETY: the handler only performs an async-signal-safe write.
    unsafe { libc::signal(libc::SIGTERM, handler as libc::sighandler_t) };

    let err = ctx.start_enter();
    Err(anyhow::Error::new(err).context(format!("booting microVM {}", spec.name)))
}
