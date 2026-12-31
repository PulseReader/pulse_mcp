use std::{
    io::{self, BufRead, Write},
    mem,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use pulse_cloud::CloudClient;
use pulse_core::{Access, Answer, Ask, Clouds, Problem, Question, Secret, Servers};
use pulse_ssh::{Keyring, Remembering, SshClient};

use crate::{
    KEYCHAIN,
    access::{CloudRoot, Target},
};

#[derive(Default)]
struct Terminal {
    not_saved: AtomicBool,
}

fn typed(hidden: bool) -> Option<String> {
    let mut usual: libc::termios = unsafe { mem::zeroed() };
    let hide = hidden && unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut usual) } == 0;
    if hide {
        let mut quiet = usual;
        quiet.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &quiet) };
    }
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line);
    if hide {
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &usual) };
        eprintln!();
    }
    line.truncate(line.trim_end_matches(['\n', '\r']).len());
    matches!(read, Ok(count) if count > 0).then_some(line)
}

fn prompt(text: &str) {
    eprint!("{text}");
    let _ = io::stderr().flush();
}

impl Ask for Terminal {
    fn ask(&self, question: Question) -> Option<Answer> {
        match question {
            Question::TrustServer {
                server,
                key_type,
                fingerprint,
            } => {
                eprintln!("{server} has not been seen before.");
                eprintln!("Its {key_type} key fingerprint is {fingerprint}");
                prompt("Trust it? Type yes to continue: ");
                Some(match typed(false) {
                    Some(answer) if answer.trim() == "yes" => Answer::Trust,
                    _ => Answer::Cancel,
                })
            }
            Question::Password { server, user } => {
                prompt(&format!("Password for {user} on {server}: "));
                Some(typed(true).map_or(Answer::Cancel, |line| Answer::Secret(Secret::new(line))))
            }
            Question::Passphrase { key } => {
                prompt(&format!("Passphrase for {}: ", key.display()));
                Some(typed(true).map_or(Answer::Cancel, |line| Answer::Secret(Secret::new(line))))
            }
            Question::SecretKey { id, .. } => {
                if id.is_empty() {
                    prompt("Account key or SAS token: ");
                } else {
                    prompt(&format!("Secret access key for {id}: "));
                }
                Some(typed(true).map_or(Answer::Cancel, |line| Answer::Secret(Secret::new(line))))
            }
        }
    }

    fn tell(&self, problem: Problem) {
        self.not_saved.store(true, Ordering::Relaxed);
        eprintln!("{problem}");
    }
}

fn cloud(held: &CloudRoot) -> Result<(), String> {
    let terminal = Terminal::default();
    CloudClient::new(Arc::new(pulse_cloud::Keyring::new(KEYCHAIN)))
        .connect(&held.bucket, &terminal)
        .map_err(|problem| problem.to_string())?;
    let address = held.bucket.address("");
    if terminal.not_saved.load(Ordering::Relaxed) {
        println!(
            "{address} opened, but the key couldn’t be saved, so pulse-mcp still can’t sign in on its own."
        );
    } else if matches!(held.bucket.access, Access::Key(_)) {
        println!("pulse-mcp can now open {address} without asking.");
    } else {
        println!("{address} opens without typing anything, so there’s nothing to save.");
    }
    Ok(())
}

pub fn run(text: &str) -> Result<(), String> {
    if let Some(held) = CloudRoot::parse(text) {
        return cloud(&held?);
    }
    let target = Target::parse(text)
        .ok_or_else(|| format!("{text} should look like [user@]host[:port]."))?;
    let client = SshClient::new();
    let server = target.server(&client);
    let terminal = Terminal::default();
    Remembering::new(client, Arc::new(Keyring::new(KEYCHAIN)))
        .connect(&server, &terminal)
        .map_err(|problem| problem.to_string())?;
    let after = if terminal.not_saved.load(Ordering::Relaxed) {
        "What you typed couldn’t be saved, so pulse-mcp still can’t sign in on its own."
    } else {
        "pulse-mcp can now open its logs without asking."
    };
    println!("Signed in to {} as {}. {after}", server.host, server.user);
    Ok(())
}
