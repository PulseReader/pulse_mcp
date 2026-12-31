mod access;
mod format;
mod hub;
mod login;
mod secrets;
mod tools;

use std::{env, mem, process::ExitCode, ptr, sync::Arc};

use pulse_core::Clock;
use pulse_ssh::SshClient;
use rmcp::{ServiceExt, transport::stdio};

use crate::{
    access::{Access, Allowed},
    hub::Hub,
    tools::Logs,
};

pub const KEYCHAIN: &str = "PulseReader MCP";

const HELP: &str = "\
pulse-mcp lets an AI assistant read and search your logs through MCP.

Usage:
  pulse-mcp [options] <log file or folder>...
  pulse-mcp login [user@]host[:port]
  pulse-mcp login <cloud address>

It reads only what you list here, plus what you allow the AI to add, and never
changes it.

Options:
  --ssh <host:/path>      A folder or log on a server. May be repeated.
                          user@host:/path and ssh://user@host:port/path work too.
  --ssh-list <a,b,...>    Several of those in one, separated by commas.
  --cloud <address>       A folder or log in cloud storage: s3://bucket/folder,
                          gs://bucket/folder or az://account/container/folder.
                          A cloud address on its own works too. May be repeated.
  --cloud-list <a,b,...>  Several of those in one, separated by commas.
  --allow <place>         A place the AI may add while you chat: a folder,
                          host:/path, a cloud address, or '*:/path' for that
                          folder on any server you've signed in to. May be
                          repeated.
  --allow-list <a,b,...>  Several of those in one, separated by commas.
  --remote-lines <n|all>  Lines first loaded from each server or cloud log.
                          Default 100000.
  --show-secrets          Don't hide passwords and tokens in what the AI sees.
  -h, --help              Show this.
  -V, --version           Show the version.

Cloud storage uses this computer's sign-in (aws, gcloud or az). Add to the
address, in quotes: ?profile=NAME, ?key=ACCESS_KEY_ID, ?key (an Azure account
key or SAS token), ?key-file=PATH or ?public; and &region=... or &endpoint=...
if needed. The AI can't choose or change these.

login signs in once, in your terminal: to a server, so that its key is trusted
and its password is kept in your keychain, or to a cloud address with ?key, so
that its secret key is kept there.
";

#[derive(Debug, PartialEq)]
struct Options {
    paths: Vec<String>,
    servers: Vec<String>,
    clouds: Vec<String>,
    allow: Vec<String>,
    server_lines: Option<usize>,
    hide_secrets: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            servers: Vec::new(),
            clouds: Vec::new(),
            allow: Vec::new(),
            server_lines: Some(100_000),
            hide_secrets: true,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Wanted {
    Help,
    Version,
    Login(String),
    Serve(Options),
}

fn unfilled(arg: &str) -> bool {
    arg.is_empty() || (arg.starts_with("${") && arg.ends_with('}'))
}

fn listed(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split([',', '\n'])
        .map(str::trim)
        .filter(|item| !unfilled(item))
        .map(str::to_string)
}

fn wanted(args: impl IntoIterator<Item = String>) -> Result<Wanted, String> {
    let mut args = args.into_iter().peekable();
    if args.next_if(|arg| arg == "login").is_some() {
        return match (args.next(), args.next()) {
            (Some(server), None) if !server.starts_with('-') => Ok(Wanted::Login(server)),
            _ => Err(
                "Use it as: pulse-mcp login [user@]host[:port], or login \"s3://bucket?key=ID\""
                    .into(),
            ),
        };
    }
    let mut options = Options::default();
    let mut only_paths = false;
    while let Some(arg) = args.next() {
        if unfilled(&arg) {
            continue;
        }
        if only_paths || !arg.starts_with('-') || arg == "-" {
            options.paths.push(arg);
            continue;
        }
        let (name, joined) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        let mut value = || {
            joined
                .clone()
                .or_else(|| args.next())
                .ok_or_else(|| format!("{name} needs a value."))
        };
        match name {
            "--" => only_paths = true,
            "--ssh" => options.servers.push(value()?),
            "--ssh-list" => options.servers.extend(listed(&value()?)),
            "--cloud" => options
                .clouds
                .extend(Some(value()?).filter(|place| !unfilled(place.trim()))),
            "--cloud-list" => options.clouds.extend(listed(&value()?)),
            "--allow" => options
                .allow
                .extend(Some(value()?).filter(|place| !unfilled(place.trim()))),
            "--allow-list" => options.allow.extend(listed(&value()?)),
            "--remote-lines" => {
                let lines = value()?;
                options.server_lines = match lines.as_str() {
                    "all" => None,
                    number => Some(
                        number
                            .parse()
                            .ok()
                            .filter(|number| *number > 0)
                            .ok_or_else(|| {
                                format!("{number} isn't a number of lines or \"all\".")
                            })?,
                    ),
                };
            }
            "--show-secrets" => options.hide_secrets = false,
            "-h" | "--help" => return Ok(Wanted::Help),
            "-V" | "--version" => return Ok(Wanted::Version),
            _ => return Err(format!("There's no option {name}. Run pulse-mcp --help.")),
        }
    }
    Ok(Wanted::Serve(options))
}

fn local_offset_minutes() -> i64 {
    let mut parts: libc::tm = unsafe { mem::zeroed() };
    let now = unsafe { libc::time(ptr::null_mut()) };
    if unsafe { libc::localtime_r(&now, &mut parts) }.is_null() {
        return 0;
    }
    #[allow(clippy::useless_conversion)]
    let seconds = i64::from(parts.tm_gmtoff);
    seconds / 60
}

fn serve(options: Options) -> Result<(), String> {
    let client = Arc::new(SshClient::new());
    let access = Access::new(
        &options.paths,
        &options.servers,
        &options.clouds,
        &options.allow,
        &client,
    )?;
    for note in &access.left_out {
        eprintln!("pulse-mcp: {note}");
    }
    if access.is_empty() && access.allowed.is_empty() {
        eprintln!(
            "pulse-mcp: nothing to read yet. Add log files, folders, cloud addresses or --ssh servers to its arguments."
        );
    }
    let zone = Clock::minutes(local_offset_minutes());
    let servers = access
        .remote
        .iter()
        .map(|held| held.server.clone())
        .collect();
    let allowed = access.allowed.iter().filter_map(|rule| match rule {
        Allowed::In(held) => Some(held),
        _ => None,
    });
    let buckets = allowed
        .chain(&access.cloud)
        .map(|held| held.bucket.clone())
        .collect();
    let hub = Arc::new(Hub::start(zone, servers, buckets, options.server_lines));
    let logs = Logs::new(
        hub.clone(),
        access,
        client.clone(),
        zone,
        options.hide_secrets,
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| format!("It couldn't start: {error}."))?;
    let served = runtime.block_on(async {
        let service = logs
            .serve(stdio())
            .await
            .map_err(|error| format!("The MCP client didn't connect: {error}."))?;
        service
            .waiting()
            .await
            .map_err(|error| format!("The MCP connection broke: {error}."))?;
        Ok(())
    });
    hub.stop();
    runtime.shutdown_background();
    served
}

fn main() -> ExitCode {
    let done = match wanted(env::args().skip(1)) {
        Ok(Wanted::Help) => {
            print!("{HELP}");
            Ok(())
        }
        Ok(Wanted::Version) => {
            println!("pulse-mcp {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Ok(Wanted::Login(server)) => login::run(&server),
        Ok(Wanted::Serve(options)) => serve(options),
        Err(problem) => Err(problem),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("pulse-mcp: {problem}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(args: &[&str]) -> Result<Wanted, String> {
        wanted(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn arguments_say_what_may_be_read() {
        assert_eq!(
            read(&[
                "~/logs",
                "--ssh",
                "web1:/var/log",
                "--ssh=db:/var/log",
                "--",
                "-odd.log"
            ]),
            Ok(Wanted::Serve(Options {
                paths: vec!["~/logs".into(), "-odd.log".into()],
                servers: vec!["web1:/var/log".into(), "db:/var/log".into()],
                ..Options::default()
            }))
        );
        assert_eq!(
            read(&["--remote-lines", "all", "--show-secrets"]),
            Ok(Wanted::Serve(Options {
                server_lines: None,
                hide_secrets: false,
                ..Options::default()
            }))
        );
        assert_eq!(
            read(&["login", "me@web1"]),
            Ok(Wanted::Login("me@web1".into()))
        );
        assert_eq!(
            read(&[
                "--ssh-list=web1:/var/log, db:/var/log,",
                "--",
                "${user_config.folders}",
                "",
                "/logs"
            ]),
            Ok(Wanted::Serve(Options {
                paths: vec!["/logs".into()],
                servers: vec!["web1:/var/log".into(), "db:/var/log".into()],
                ..Options::default()
            }))
        );
        assert_eq!(
            read(&["--ssh-list=${user_config.servers}"]),
            Ok(Wanted::Serve(Options::default()))
        );
        assert_eq!(
            read(&[
                "--allow",
                "*:/var/log",
                "--allow-list=/srv, web1:/var/log,",
                "--allow=${user_config.allow}",
                "--allow-list=${user_config.allow}",
            ]),
            Ok(Wanted::Serve(Options {
                allow: vec!["*:/var/log".into(), "/srv".into(), "web1:/var/log".into()],
                ..Options::default()
            }))
        );
        assert_eq!(
            read(&[
                "s3://logs/api",
                "--cloud=gs://logs?public",
                "--cloud-list=az://acct/logs, s3://more,",
                "--cloud-list=${user_config.buckets}",
                "--cloud=${user_config.buckets}",
            ]),
            Ok(Wanted::Serve(Options {
                paths: vec!["s3://logs/api".into()],
                clouds: vec![
                    "gs://logs?public".into(),
                    "az://acct/logs".into(),
                    "s3://more".into()
                ],
                ..Options::default()
            }))
        );
        assert_eq!(read(&["--help"]), Ok(Wanted::Help));
        for wrong in [
            &["--ssh"][..],
            &["--remote-lines=0"],
            &["--delete"],
            &["login"],
            &["login", "a", "b"],
            &["--cloud"],
        ] {
            assert!(read(wrong).is_err(), "{wrong:?}");
        }
    }
}
