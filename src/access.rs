use std::{
    env, fs,
    path::{Path, PathBuf},
};

use pulse_core::{FileSet, Place, Problem, Server, Servers, SignIn, base_name, group_files};
use pulse_sources::LocalFiles;
use pulse_ssh::{SshClient, SshConfig};

pub const MOST_TOGETHER: usize = 20;

pub type Key = (Option<String>, String, String);

#[derive(Clone, Debug)]
pub struct SetRef {
    pub server: Option<String>,
    pub folder: String,
    pub name: String,
    pub file: String,
    pub shown: String,
}

impl SetRef {
    pub fn key(&self) -> Key {
        (self.server.clone(), self.folder.clone(), self.name.clone())
    }

    pub fn remote(server: &str, label: &str, folder: &str, set: &FileSet) -> Self {
        let folder = set
            .files
            .first()
            .and_then(|file| file.path.rsplit_once('/'))
            .map_or(folder, |(parent, _)| parent)
            .trim_end_matches('/');
        Self {
            server: Some(server.into()),
            folder: folder.into(),
            name: set.name.clone(),
            file: format!("{folder}/{}", set.name),
            shown: format!("{label}:{folder}/{}", set.name),
        }
    }
}

pub struct Target {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl Target {
    pub fn parse(text: &str) -> Option<Self> {
        let (user, rest) = match text.rsplit_once('@') {
            Some((user, rest)) => (Some(user), rest),
            None => (None, text),
        };
        let (host, port) = match rest.strip_prefix('[') {
            Some(rest) => {
                let (host, after) = rest.split_once(']')?;
                let port = match after {
                    "" => None,
                    after => Some(after.strip_prefix(':')?.parse().ok()?),
                };
                (host, port)
            }
            None => match rest.split_once(':') {
                Some((host, port)) => (host, Some(port.parse().ok()?)),
                None => (rest, None),
            },
        };
        let clean = !host.is_empty()
            && !host.starts_with('-')
            && !host.contains(['/', ' '])
            && user.is_none_or(|user| !user.is_empty());
        clean.then(|| Self {
            user: user.map(String::from),
            host: host.into(),
            port,
        })
    }

    pub fn server(&self, client: &SshClient) -> Server {
        let alias = client
            .known()
            .into_iter()
            .find(|held| held.name == self.host);
        if self.user.is_none()
            && self.port.is_none()
            && let Some(alias) = alias
        {
            return alias;
        }
        let home = env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        let entry = SshConfig::load(&home).lookup(&self.host);
        let user = self
            .user
            .clone()
            .or(entry.user)
            .unwrap_or_else(|| env::var("USER").unwrap_or_default());
        let port = self.port.or(entry.port).unwrap_or(22);
        Server {
            name: match alias {
                Some(_) => self.host.clone(),
                None => format!("{user}@{}:{port}", self.host),
            },
            host: entry.host.unwrap_or_else(|| self.host.clone()),
            sign_in: alias.map_or(SignIn::Agent, |alias| alias.sign_in),
            port,
            user,
        }
    }
}

pub fn tidy(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    (!parts.contains(&"..")).then(|| format!("/{}", parts.join("/")))
}

fn remote(text: &str) -> Option<(&str, Target, String)> {
    let (label, path) = match text.strip_prefix("ssh://") {
        Some(rest) => rest.split_at(rest.find('/')?),
        None => {
            let at = text.find(":/")?;
            (&text[..at], &text[at + 1..])
        }
    };
    Some((label, Target::parse(label)?, tidy(path)?))
}

fn expanded(path: &str) -> PathBuf {
    let home = || env::var_os("HOME").map(PathBuf::from);
    let path = match path.strip_prefix('~') {
        Some("") => home(),
        Some(rest) => rest
            .strip_prefix('/')
            .and_then(|rest| Some(home()?.join(rest))),
        None => None,
    }
    .unwrap_or_else(|| PathBuf::from(path));
    match env::current_dir() {
        Ok(here) => here.join(path),
        Err(_) => path,
    }
}

pub struct OneFile {
    pub folder: PathBuf,
    pub name: String,
    target: PathBuf,
}

pub struct Remote {
    pub label: String,
    pub server: Server,
    pub path: String,
}

impl Remote {
    pub fn inside(&self, path: &str) -> bool {
        path == self.path
            || path
                .strip_prefix(self.path.trim_end_matches('/'))
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

pub enum Found {
    Local(Vec<SetRef>),
    Remote { root: usize, path: String },
    Name(String),
}

#[derive(Default)]
pub struct Access {
    pub folders: Vec<PathBuf>,
    pub files: Vec<OneFile>,
    pub remote: Vec<Remote>,
    pub left_out: Vec<String>,
    local: LocalFiles,
}

impl Access {
    pub fn new(paths: &[String], servers: &[String], client: &SshClient) -> Result<Self, String> {
        let mut access = Self::default();
        for path in paths {
            access.allow(path);
        }
        for text in servers {
            let (label, target, path) = remote(text).ok_or_else(|| {
                format!("{text} should look like host:/path, user@host:/path or ssh://user@host:port/path.")
            })?;
            let mut server = target.server(client);
            if access
                .remote
                .iter()
                .any(|held| held.server.name == server.name && held.server != server)
            {
                server.name = format!("{}@{}:{}", server.user, server.name, server.port);
            }
            access.remote.push(Remote {
                label: label.into(),
                server,
                path,
            });
        }
        Ok(access)
    }

    fn allow(&mut self, path: &str) {
        let given = expanded(path);
        match fs::canonicalize(&given) {
            Ok(real) if real.is_dir() => self.folders.push(real),
            Ok(target) => {
                let folder = given
                    .parent()
                    .and_then(|parent| fs::canonicalize(parent).ok());
                let name = given.file_name().and_then(|name| name.to_str());
                match (folder, name) {
                    (Some(folder), Some(name)) => self.files.push(OneFile {
                        folder,
                        name: base_name(name),
                        target,
                    }),
                    _ => self.left_out.push(format!("{path} can’t be read.")),
                }
            }
            Err(error) => self
                .left_out
                .push(format!("{path} can’t be opened: {error}.")),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.folders.is_empty() && self.files.is_empty() && self.remote.is_empty()
    }

    pub fn sets(&self, folder: &Path) -> Result<Vec<FileSet>, Problem> {
        self.local.list(&folder.to_string_lossy()).map(group_files)
    }

    fn allows(&self, folder: &Path, name: &str) -> bool {
        self.folders.iter().any(|root| folder.starts_with(root))
            || self
                .files
                .iter()
                .any(|file| file.folder == folder && file.name == name)
    }

    fn allows_file(&self, real: &Path) -> bool {
        let (Some(folder), Some(name)) = (
            real.parent(),
            real.file_name().and_then(|name| name.to_str()),
        ) else {
            return false;
        };
        self.allows(folder, &base_name(name)) || self.files.iter().any(|file| file.target == real)
    }

    pub fn points_outside(&self, set: &FileSet) -> bool {
        set.files
            .iter()
            .any(|file| fs::canonicalize(&file.path).is_ok_and(|real| !self.allows_file(&real)))
    }

    fn vetted(&self, folder: &Path, set: FileSet) -> Result<SetRef, String> {
        let whole = folder.join(&set.name);
        if !self.allows(folder, &set.name) {
            return Err(outside(&whole));
        }
        for file in &set.files {
            let real = fs::canonicalize(&file.path)
                .map_err(|error| format!("{} can’t be opened: {error}.", file.path))?;
            if !self.allows_file(&real) {
                return Err(format!(
                    "{} points to {}, which is outside what pulse-mcp may read. The user can add that folder to its arguments.",
                    file.path,
                    real.display()
                ));
            }
        }
        Ok(SetRef {
            server: None,
            folder: folder.to_string_lossy().into_owned(),
            file: set
                .files
                .last()
                .map_or_else(String::new, |file| file.path.clone()),
            name: set.name,
            shown: whole.to_string_lossy().into_owned(),
        })
    }

    pub fn inside(&self, path: &str) -> Result<PathBuf, String> {
        let real = fs::canonicalize(expanded(path))
            .map_err(|error| format!("{path} can’t be opened: {error}."))?;
        if self.folders.iter().any(|root| real.starts_with(root)) {
            Ok(real)
        } else {
            Err(outside(&real))
        }
    }

    fn local(&self, path: &Path) -> Result<Vec<SetRef>, String> {
        if path.is_dir() {
            let folder = fs::canonicalize(path)
                .map_err(|error| format!("{} can’t be opened: {error}.", path.display()))?;
            let held = self.files.iter().any(|file| file.folder == folder);
            if !held && !self.folders.iter().any(|root| folder.starts_with(root)) {
                return Err(outside(&folder));
            }
            let found: Vec<SetRef> = self
                .sets(&folder)
                .map_err(|problem| problem.to_string())?
                .into_iter()
                .filter(|set| !set.name.starts_with('.') && self.allows(&folder, &set.name))
                .filter_map(|set| self.vetted(&folder, set).ok())
                .collect();
            return match found.len() {
                0 => Err(format!("{} has no logs in it.", folder.display())),
                1..=MOST_TOGETHER => Ok(found),
                many => Err(format!(
                    "{} has {many} logs, more than the {MOST_TOGETHER} that open together. Name one of them.",
                    folder.display()
                )),
            };
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
        else {
            return Err(format!("{} isn’t a log file.", path.display()));
        };
        let folder = fs::canonicalize(parent)
            .map_err(|error| format!("{} can’t be opened: {error}.", path.display()))?;
        let wanted = base_name(name);
        if !self.allows(&folder, &wanted) {
            return Err(outside(&folder.join(name)));
        }
        let set = self
            .sets(&folder)
            .map_err(|problem| problem.to_string())?
            .into_iter()
            .find(|set| set.name == wanted || set.files.iter().any(|file| file.name == name))
            .ok_or_else(|| format!("There’s no log at {}.", path.display()))?;
        Ok(vec![self.vetted(&folder, set)?])
    }

    pub fn find(&self, log: &str) -> Result<Found, String> {
        let log = log.trim();
        if log.is_empty() {
            return Err("Say which log to open. list_logs shows them.".into());
        }
        let on_server = self.remote.iter().enumerate().filter_map(|(root, held)| {
            let path = log.strip_prefix(&held.label)?.strip_prefix(':')?;
            Some((root, held.inside(&tidy(path)?), tidy(path)?))
        });
        let mut refused = false;
        for (root, allowed, path) in on_server {
            if allowed {
                return Ok(Found::Remote { root, path });
            }
            refused = true;
        }
        if refused {
            return Err(outside(Path::new(log)));
        }
        if log.starts_with('/') || log.starts_with('~') {
            return self.local(&expanded(log)).map(Found::Local);
        }
        let mut found: Vec<PathBuf> = self
            .folders
            .iter()
            .map(|root| root.join(log))
            .filter(|path| path.exists())
            .chain(
                self.files
                    .iter()
                    .filter(|file| file.name == log)
                    .map(|file| file.folder.join(&file.name)),
            )
            .collect();
        found.sort();
        found.dedup();
        match found.as_slice() {
            [one] => self.local(one).map(Found::Local),
            [] if !self.remote.is_empty() => Ok(Found::Name(log.into())),
            [] => Err(format!(
                "There’s no log called {log}. list_logs shows the ones you can open."
            )),
            several => Err(format!(
                "Several logs are called {log}: {}. Use the full path.",
                several
                    .iter()
                    .map(|path| path.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}

fn outside(path: &Path) -> String {
    format!(
        "{} is outside what pulse-mcp may read. It reads only the files, folders and servers in its arguments; list_logs shows them.",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn server_paths_are_read_in_three_forms() {
        let read = |text| {
            remote(text).map(|(label, target, path)| {
                (
                    label.to_string(),
                    target.user,
                    target.host,
                    target.port,
                    path,
                )
            })
        };
        let some = |text: &str| Some(text.to_string());
        assert_eq!(
            read("web1:/var/log/"),
            Some(("web1".into(), None, "web1".into(), None, "/var/log".into()))
        );
        assert_eq!(
            read("deploy@web1:/var/log/app.log"),
            Some((
                "deploy@web1".into(),
                some("deploy"),
                "web1".into(),
                None,
                "/var/log/app.log".into()
            ))
        );
        assert_eq!(
            read("ssh://me@[::1]:2222/logs"),
            Some((
                "me@[::1]:2222".into(),
                some("me"),
                "::1".into(),
                Some(2222),
                "/logs".into()
            ))
        );
        assert_eq!(read("web1:logs"), None);
        assert_eq!(read("web1:/var/../etc"), None);
        assert_eq!(read("-oProxyCommand=x:/var"), None);
        assert_eq!(read("@web1:/var"), None);
    }

    #[test]
    fn a_server_folder_holds_only_what_is_under_it() {
        let held = Remote {
            label: "web1".into(),
            server: Server {
                name: "web1".into(),
                host: "web1".into(),
                port: 22,
                user: "me".into(),
                sign_in: SignIn::Agent,
            },
            path: "/var/log/app".into(),
        };
        assert!(held.inside("/var/log/app") && held.inside("/var/log/app/api.log"));
        assert!(!held.inside("/var/log") && !held.inside("/var/log/apple"));
    }

    #[test]
    fn only_allowed_files_and_their_rotations_open() {
        let base = std::env::temp_dir().join(format!("pulse_mcp-access-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("logs")).unwrap();
        fs::create_dir_all(base.join("single")).unwrap();
        fs::create_dir_all(base.join("secret")).unwrap();
        for file in [
            "logs/app.log",
            "logs/app.log.1",
            "single/one.log",
            "single/one.log.1",
            "single/other.log",
            "secret/key",
        ] {
            fs::write(base.join(file), "x\n").unwrap();
        }
        symlink(base.join("secret/key"), base.join("logs/trick.log")).unwrap();
        let base = fs::canonicalize(&base).unwrap();
        let mut access = Access::default();
        access.allow(&base.join("logs").to_string_lossy());
        access.allow(&base.join("single/one.log").to_string_lossy());

        let names = |log: &str| -> Vec<String> {
            match access.find(log) {
                Ok(Found::Local(sets)) => sets.iter().map(|set| set.name.clone()).collect(),
                Ok(_) => Vec::new(),
                Err(problem) => vec![problem],
            }
        };
        assert_eq!(names("app.log"), ["app.log"]);
        assert_eq!(
            names(&base.join("logs/app.log.1").to_string_lossy()),
            ["app.log"]
        );
        assert_eq!(names(&base.join("logs").to_string_lossy()), ["app.log"]);
        assert_eq!(
            names(&base.join("single/one.log").to_string_lossy()),
            ["one.log"]
        );
        assert_eq!(names("one.log"), ["one.log"]);
        assert_eq!(names(&base.join("single").to_string_lossy()), ["one.log"]);
        for refused in [
            base.join("single/other.log"),
            base.join("secret/key"),
            base.join("logs/trick.log"),
            base.join("logs/../secret/key"),
        ] {
            let said = names(&refused.to_string_lossy()).concat();
            assert!(said.contains("outside"), "{}: {said}", refused.display());
        }
        fs::remove_dir_all(base).unwrap();
    }
}
