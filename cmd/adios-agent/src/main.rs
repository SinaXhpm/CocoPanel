#![forbid(unsafe_code)]

mod cli;

#[cfg(unix)]
mod agent;
#[cfg(unix)]
mod apps;
#[cfg(unix)]
mod backupjob;
#[cfg(unix)]
mod countries;
#[cfg(unix)]
mod exec;
#[cfg(unix)]
mod files;
#[cfg(unix)]
mod firewall;
#[cfg(unix)]
mod fs_ops;
#[cfg(unix)]
mod git;
#[cfg(unix)]
mod health;
#[cfg(unix)]
mod hosttls;
#[cfg(unix)]
mod mailhost;
#[cfg(unix)]
mod mailtrace;
#[cfg(unix)]
mod offsite;
#[cfg(unix)]
mod pdns;
#[cfg(unix)]
mod scanner;
#[cfg(unix)]
mod store;
#[cfg(unix)]
mod system;
#[cfg(unix)]
mod terminal;
#[cfg(unix)]
mod training;
#[cfg(unix)]
mod tx;
#[cfg(unix)]
mod underattack;
#[cfg(unix)]
mod weblogs;

#[cfg(unix)]
fn main() {
    use adios_agent_core::protocol::AgentResponse;
    match agent::run() {
        Ok(out) => {
            println!("{}", out.json);
            if out.exit_code != 0 {
                std::process::exit(out.exit_code);
            }
        }
        Err(e) => {
            eprintln!("{e}");
            let reply = AgentResponse::err("provisioning operation rejected or failed");
            println!(
                "{}",
                serde_json::to_string(&reply).unwrap_or_else(|_| "{\"ok\":false}".to_string())
            );
            std::process::exit(1);
        }
    }
}

#[cfg(not(unix))]
fn main() {
    use adios_agent_core::protocol::AgentResponse;
    let _ = cli::parse_args(std::env::args().skip(1));
    eprintln!("adios-agent requires Linux");
    let reply = AgentResponse::err("adios-agent requires Linux");
    println!(
        "{}",
        serde_json::to_string(&reply).unwrap_or_else(|_| "{\"ok\":false}".to_string())
    );
    std::process::exit(1);
}
