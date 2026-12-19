use adios_agent_core::Result;
use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};
use std::time::Instant;

/// Runs a fixed absolute system binary under GNU `timeout` with a clean environment
/// and zero shell interpretation. Optional `stdin_bytes` are streamed privately and never logged.
pub fn run_timeout(
    deadline: Instant,
    program: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<String> {
    let output = run_output(deadline, program, args, stdin_bytes)?;
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub fn run_output(
    deadline: Instant,
    program: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<Output> {
    let output = run_unchecked(deadline, program, args, stdin_bytes)?;
    if !output.status.success() {
        return Err(format!("{program} failed ({})", output.status).into());
    }
    Ok(output)
}

/// Like `run_output`, but returns the output whatever the exit status.
pub fn run_unchecked(
    deadline: Instant,
    program: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<Output> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("agent operation timed out")?;
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.arg("--signal=KILL")
        .arg(format!("{:.6}", remaining.as_secs_f64().max(0.000001)))
        .arg(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = if let Some(input) = stdin_bytes {
        let mut child = cmd.stdin(Stdio::piped()).spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input)?;
        }
        child.wait_with_output()?
    } else {
        cmd.stdin(Stdio::null()).output()?
    };
    Ok(output)
}

/// Runs `program` under GNU `timeout` like `run_unchecked`, but keeps at most
/// `max_out` bytes of its output: more is an error and the program is
/// stopped. Input is fed from another thread, so large input and output
/// cannot block each other. Error output is discarded. Returns the exit
/// code (`None` when a signal ended it) and the output.
pub fn run_capped(
    deadline: Instant,
    program: &str,
    args: &[&str],
    stdin_bytes: Option<Vec<u8>>,
    max_out: usize,
) -> Result<(Option<i32>, Vec<u8>)> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("agent operation timed out")?;
    let mut child = Command::new("/usr/bin/timeout")
        .arg("--signal=KILL")
        .arg(format!("{:.6}", remaining.as_secs_f64().max(0.000001)))
        .arg(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let writer = match (stdin_bytes, child.stdin.take()) {
        (Some(input), Some(mut pipe)) => Some(std::thread::spawn(move || {
            let _ = pipe.write_all(&input);
        })),
        _ => None,
    };
    let mut out = Vec::new();
    let read = match child.stdout.take() {
        Some(pipe) => pipe
            .take(max_out as u64 + 1)
            .read_to_end(&mut out)
            .map(|_| ()),
        None => Err(std::io::Error::other("no output pipe")),
    };
    if read.is_err() || out.len() > max_out {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(w) = writer {
            let _ = w.join();
        }
        return Err(format!("{program}: output unreadable or larger than {max_out} bytes").into());
    }
    let status = child.wait()?;
    if let Some(w) = writer {
        let _ = w.join();
    }
    Ok((status.code(), out))
}

/// Runs `/usr/bin/getent <database> <key>`, treating exit code 2 with empty stderr as absent.
pub fn probe_nss(deadline: Instant, database: &str, key: &str) -> Result<bool> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("NSS lookup timed out")?;
    let output = Command::new("/usr/bin/timeout")
        .arg("--signal=KILL")
        .arg(format!("{:.6}", remaining.as_secs_f64().max(0.000001)))
        .arg("/usr/bin/getent")
        .args([database, key])
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(true);
    }
    if output.status.code() == Some(2) && output.stderr.is_empty() {
        return Ok(false);
    }
    Err(format!("NSS {database} lookup failed ({})", output.status).into())
}
