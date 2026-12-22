//! Switching systemd units on and off, several in one call.
//!
//! On its own, every `systemctl enable` and `disable` makes systemd read all
//! units of the server again. With many accounts that takes seconds, during
//! which systemd answers nobody. So they are told not to here, and say
//! instead whether systemd has something new to learn.

use crate::exec::{run_output, run_timeout};
use coco_agent_core::Result;
use std::path::Path;
use std::time::Instant;

const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// systemd reads its units again.
pub fn reload(deadline: Instant) -> Result<()> {
    run_timeout(deadline, SYSTEMCTL, &["daemon-reload"], None).map(drop)
}

/// Runs a verb on several units in one call; nothing when there are none.
pub fn call(deadline: Instant, verb: &[&str], units: &[&str]) -> Result<()> {
    if units.is_empty() {
        return Ok(());
    }
    run_timeout(deadline, SYSTEMCTL, &[verb, units].concat(), None).map(drop)
}

/// The units start with the server from now on. True when that is new, and
/// systemd has to `reload` to know.
pub fn enable(deadline: Instant, units: &[&str]) -> Result<bool> {
    link(deadline, "enable", units)
}

/// Begins to stop units, given with their files, and keeps them from starting
/// with the server. True when the latter is new, and systemd has to `reload`
/// to know. An error when systemd did not take it on.
pub fn switch_off(deadline: Instant, units: &[(&str, &str)]) -> Result<bool> {
    let names = |there: bool| -> Vec<&str> {
        units
            .iter()
            .filter(|(_, file)| Path::new(file).exists() == there)
            .map(|(name, _)| *name)
            .collect()
    };
    // systemd may still run a unit whose file is gone. When it does not,
    // systemctl fails over the name, so these are asked for on their own.
    let _ = call(deadline, &["--no-block", "stop"], &names(false));
    let there = names(true);
    call(deadline, &["--no-block", "stop"], &there)?;
    link(deadline, "disable", &there)
}

/// Waits until units have stopped, or there is no more time: what was begun
/// ends without anybody waiting for it.
pub fn wait_stopped(deadline: Instant, units: &[&str]) {
    let _ = call(deadline, &["stop"], units);
}

fn link(deadline: Instant, verb: &str, units: &[&str]) -> Result<bool> {
    if units.is_empty() {
        return Ok(false);
    }
    let args = [&[verb, "--no-reload"], units].concat();
    let said = run_output(deadline, SYSTEMCTL, &args, None)?;
    // It names each link it makes or takes away, and else says nothing.
    Ok(!(said.stdout.is_empty() && said.stderr.is_empty()))
}
