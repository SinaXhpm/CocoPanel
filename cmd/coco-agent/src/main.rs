#![forbid(unsafe_code)]

mod cli;
mod cronjobs;

#[cfg(unix)]
mod agent;
#[cfg(unix)]
mod apps;
#[cfg(unix)]
mod backupjob;
#[cfg(unix)]
mod containers;
#[cfg(unix)]
mod countries;
#[cfg(unix)]
mod dav;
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
mod mailimportjob;
#[cfg(unix)]
mod mailsource;
#[cfg(unix)]
mod mailtrace;
#[cfg(unix)]
mod nullroute;
#[cfg(unix)]
mod offsite;
#[cfg(unix)]
mod pamsession;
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
mod units;
#[cfg(unix)]
mod userdomains;
#[cfg(unix)]
mod weblogs;
#[cfg(unix)]
mod wordpress;

#[cfg(unix)]
fn main() {
    use coco_agent_core::protocol::AgentResponse;
    match agent::run() {
        Ok(out) => {
            println!("{}", out.json);
            if out.exit_code != 0 {
                std::process::exit(out.exit_code);
            }
        }
        Err(e) => {
            eprintln!("{e}");
            // What a customer did wrong is told; what went wrong on the
            // server may name files and programs, and stays in its log.
            let reply = AgentResponse::err(match e.downcast_ref::<exec::Shown>() {
                Some(shown) => shown.to_string(),
                None => "the server could not do this; the reason is in its log".to_string(),
            });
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
    use coco_agent_core::protocol::AgentResponse;
    let _ = cli::parse_args(std::env::args().skip(1));
    eprintln!("coco-agent requires Linux");
    let reply = AgentResponse::err("coco-agent requires Linux");
    println!(
        "{}",
        serde_json::to_string(&reply).unwrap_or_else(|_| "{\"ok\":false}".to_string())
    );
    std::process::exit(1);
}
