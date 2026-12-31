use std::{
    env, fs,
    path::{Path, PathBuf},
};

use pulse_core::{
    Access as SignInBy, Bucket, EVERY_FILE, FileSet, Location, Place, Problem, Server, Servers,
    SignIn, base_name, group_files,
};
use pulse_sources::LocalFiles;
use pulse_ssh::{SshClient, SshConfig};

pub const MOST_TOGETHER: usize = 20;

pub type Key = (u8, String, String, String);

#[derive(Clone, Debug)]
pub struct SetRef {
    pub location: Location,
    pub folder: String,
    pub name: String,
    pub file: String,
    pub shown: String,
}

fn holder<'a>(folder: &'a str, set: &'a FileSet) -> &'a str {
    set.files
        .first()
        .and_then(|file| file.path.rsplit_once('/'))
        .map_or(folder, |(parent, _)| parent)
        .trim_end_matches('/')
}

pub fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.into()
    } else {
        format!("{}/{name}", folder.trim_end_matches('/'))
    }
}

pub fn every(path: &str) -> Option<&str> {
    match path.strip_suffix(EVERY_FILE)? {
        "" => Some(""),
        above => above.strip_suffix('/'),
    }
}

impl SetRef {
    pub fn key(&self) -> Key {
        let (kind, place) = match &self.location {
            Location::ThisComputer => (0, ""),
            Location::Server(name) => (1, name.as_str()),
            Location::Cloud(name) => (2, name.as_str()),
        };
        (kind, place.into(), self.folder.clone(), self.name.clone())
    }

    pub fn remote(server: &str, label: &str, folder: &str, set: &FileSet) -> Self {
        let folder = holder(folder, set);
        Self {
            location: Location::Server(server.into()),
            folder: folder.into(),
            name: set.name.clone(),
            file: format!("{folder}/{}", set.name),
            shown: format!("{label}:{folder}/{}", set.name),
        }
    }

    pub fn cloud(bucket: &Bucket, folder: &str, set: &FileSet) -> Self {
        let folder = if set.name == EVERY_FILE {
            folder
        } else {
            holder("", set)
        };
        let file = join(folder, &set.name);
        Self {
            location: Location::Cloud(bucket.name.clone()),
            folder: folder.into(),
            name: set.name.clone(),
            shown: bucket.address(&file),
            file,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CloudRoot {
    pub bucket: Bucket,
    pub path: String,
}

impl CloudRoot {
    pub fn parse(text: &str) -> Option<Result<Self, String>> {
        let parsed = Bucket::parse(text)?;
        Some(parsed.map(|(mut bucket, path)| {
            if let SignInBy::KeyFile(file) = &bucket.access {
                bucket.access = SignInBy::KeyFile(expanded(&file.to_string_lossy()));
                bucket.name = bucket.default_name();
            }
            let path = every(&path).unwrap_or(&path).to_string();
            Self { bucket, path }
        }))
    }

    pub fn address(&self) -> String {
        self.bucket.address(&self.path)
    }

    pub fn takes_a_key(&self) -> bool {
        matches!(self.bucket.access, SignInBy::Key(_))
    }

    pub fn sign_in_address(&self) -> String {
        let bucket = &self.bucket;
        let mut options = Vec::new();
        match &bucket.access {
            SignInBy::Computer => {}
            SignInBy::Profile(name) => options.push(format!("profile={name}")),
            SignInBy::Key(id) if id.is_empty() => options.push("key".into()),
            SignInBy::Key(id) => options.push(format!("key={id}")),
            SignInBy::KeyFile(file) => options.push(format!("key-file={}", file.display())),
            SignInBy::Public => options.push("public".into()),
        }
        if !bucket.region.is_empty() {
            options.push(format!("region={}", bucket.region));
        }
        if !bucket.endpoint.is_empty() {
            options.push(format!("endpoint={}", bucket.endpoint));
        }
        let address = bucket.address("");
        if options.is_empty() {
            address
        } else {
            format!("{address}?{}", options.join("&"))
        }
    }

    pub fn holds(&self, bucket: &Bucket, path: &str) -> bool {
        self.bucket.provider == bucket.provider
            && self.bucket.account == bucket.account
            && self.bucket.container == bucket.container
            && (self.path.is_empty() || within(&self.path, path))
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

#[derive(Clone)]
pub struct OneFile {
    pub folder: PathBuf,
    pub name: String,
    target: PathBuf,
}

#[derive(Clone)]
pub struct Remote {
    pub label: String,
    pub server: Server,
    pub path: String,
}

impl Remote {
    pub fn inside(&self, path: &str) -> bool {
        within(&self.path, path)
    }
}

fn within(folder: &str, path: &str) -> bool {
    path == folder
        || path
            .strip_prefix(folder.trim_end_matches('/'))
            .is_some_and(|rest| rest.starts_with('/'))
}

fn same(a: &Server, b: &Server) -> bool {
    a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port && a.user == b.user
}

#[derive(Clone)]
pub enum Allowed {
    Here(PathBuf),
    On(Remote),
    Anywhere(String),
    In(CloudRoot),
}

pub enum Adding {
    Folder { path: PathBuf, new: bool },
    File { path: PathBuf, new: bool },
    Server { held: Remote, new: bool },
    Cloud { held: CloudRoot, new: bool },
}

pub enum Found {
    Local(Vec<SetRef>),
    Remote { root: usize, path: String },
    Cloud { root: usize, path: String },
    Name(String),
}

#[derive(Clone, Default)]
pub struct Access {
    pub folders: Vec<PathBuf>,
    pub files: Vec<OneFile>,
    pub remote: Vec<Remote>,
    pub cloud: Vec<CloudRoot>,
    pub allowed: Vec<Allowed>,
    pub left_out: Vec<String>,
    local: LocalFiles,
}

impl Access {
    pub fn new(
        paths: &[String],
        servers: &[String],
        clouds: &[String],
        allow: &[String],
        client: &SshClient,
    ) -> Result<Self, String> {
        let mut access = Self::default();
        for path in paths {
            match CloudRoot::parse(path) {
                Some(held) => access.cloud.push(held?),
                None => access.allow(path),
            }
        }
        for text in clouds {
            let held = CloudRoot::parse(text).ok_or_else(|| {
                format!(
                    "{text} should look like s3://bucket/folder, gs://bucket/folder or az://account/container/folder."
                )
            })??;
            access.cloud.push(held);
        }
        for text in servers {
            if let Some(held) = CloudRoot::parse(text) {
                access.cloud.push(held?);
                continue;
            }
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
        for text in allow {
            access.permit(text, client)?;
        }
        Ok(access)
    }

    fn permit(&mut self, text: &str, client: &SshClient) -> Result<(), String> {
        let text = text.trim();
        if let Some(held) = CloudRoot::parse(text) {
            self.allowed.push(Allowed::In(held?));
        } else if let Some((label, target, path)) = remote(text) {
            let rule = if target.host != "*" {
                Allowed::On(Remote {
                    label: label.into(),
                    server: target.server(client),
                    path,
                })
            } else if target.user.is_none() && target.port.is_none() {
                Allowed::Anywhere(path)
            } else {
                return Err(format!(
                    "--allow {text}: * stands for any server and takes no user or port."
                ));
            };
            self.allowed.push(rule);
        } else if !text.starts_with(['/', '~', '.']) && text.contains(':') {
            return Err(format!(
                "--allow {text} should be a folder here, host:/path, *:/path or a cloud address such as s3://bucket/folder."
            ));
        } else {
            let path = expanded(text);
            if !path.exists() {
                self.left_out
                    .push(format!("--allow {text}: there’s nothing there yet."));
            }
            self.allowed.push(Allowed::Here(path));
        }
        Ok(())
    }

    fn permits_here(&self, path: &Path) -> bool {
        self.allowed.iter().any(|rule| {
            let Allowed::Here(place) = rule else {
                return false;
            };
            fs::canonicalize(place).is_ok_and(|real| path.starts_with(real))
                || place
                    .parent()
                    .zip(place.file_name())
                    .is_some_and(|(parent, name)| {
                        fs::canonicalize(parent)
                            .is_ok_and(|parent| path.starts_with(parent.join(name)))
                    })
        })
    }

    fn permits_server(
        &self,
        label: &str,
        server: &Server,
        path: &str,
        client: &SshClient,
        program: &str,
    ) -> Result<(), String> {
        let mut unsigned = false;
        for rule in &self.allowed {
            match rule {
                Allowed::On(held) if same(&held.server, server) && held.inside(path) => {
                    return Ok(());
                }
                Allowed::Anywhere(folder) if within(folder, path) => {
                    if client.trusts(server) {
                        return Ok(());
                    }
                    unsigned = true;
                }
                _ => {}
            }
        }
        Err(if unsigned {
            format!(
                "This computer hasn’t accepted the key of {label} yet, so it wasn’t contacted. The user can run `{program} login {label}` in a terminal, then ask again."
            )
        } else {
            not_allowed(&format!("{label}:{path}"))
        })
    }

    pub fn wanted(
        &self,
        location: &str,
        client: &SshClient,
        program: &str,
    ) -> Result<Adding, String> {
        let location = location.trim();
        if location.starts_with(['/', '~']) {
            return self.wanted_here(location);
        }
        if let Some(asked) = CloudRoot::parse(location) {
            return self.wanted_in_cloud(location, asked?);
        }
        let Some((label, target, path)) =
            remote(location).filter(|(_, target, _)| target.host != "*")
        else {
            return Err(format!(
                "“{location}” isn’t a full path on this computer, host:/path on a server or a cloud address such as s3://bucket/folder."
            ));
        };
        let mut server = target.server(client);
        if let Some(held) = self
            .remote
            .iter()
            .find(|held| same(&held.server, &server) && held.inside(&path))
        {
            let held = Remote {
                path,
                ..held.clone()
            };
            return Ok(Adding::Server { held, new: false });
        }
        self.permits_server(label, &server, &path, client, program)?;
        let taken = |held: &Server| held.name == server.name && *held != server;
        if self.remote.iter().any(|held| taken(&held.server)) || client.known().iter().any(taken) {
            server.name = format!("{}@{}:{}", server.user, server.name, server.port);
        }
        let held = Remote {
            label: label.into(),
            server,
            path,
        };
        Ok(Adding::Server { held, new: true })
    }

    fn wanted_in_cloud(&self, location: &str, asked: CloudRoot) -> Result<Adding, String> {
        unchosen(&asked.bucket)?;
        let held_by = |root: &CloudRoot| root.holds(&asked.bucket, &asked.path);
        let readable = self.cloud.iter().find(|root| held_by(root));
        let rule = readable.or_else(|| {
            self.allowed.iter().find_map(|rule| match rule {
                Allowed::In(root) if held_by(root) => Some(root),
                _ => None,
            })
        });
        let Some(rule) = rule else {
            return Err(not_allowed(location));
        };
        Ok(Adding::Cloud {
            new: readable.is_none(),
            held: CloudRoot {
                bucket: rule.bucket.clone(),
                path: asked.path,
            },
        })
    }

    fn wanted_here(&self, location: &str) -> Result<Adding, String> {
        let given = expanded(location);
        let failed = |error| format!("{location} can’t be opened: {error}.");
        let real = fs::canonicalize(&given).map_err(failed)?;
        if real.is_dir() {
            let new = !self.folders.iter().any(|root| real.starts_with(root));
            if new && !self.permits_here(&real) {
                return Err(not_allowed(location));
            }
            return Ok(Adding::Folder { path: real, new });
        }
        let (Some(parent), Some(name)) =
            (given.parent(), given.file_name().and_then(|n| n.to_str()))
        else {
            return Err(format!("{location} isn’t a log file."));
        };
        let folder = fs::canonicalize(parent).map_err(failed)?;
        let path = folder.join(name);
        let new = !(self.allows(&folder, &base_name(name)) && self.allows_file(&real));
        if new && !(self.permits_here(&real) && self.permits_here(&path)) {
            return Err(not_allowed(location));
        }
        Ok(Adding::File { path, new })
    }

    pub fn places(&self) -> Vec<String> {
        self.allowed
            .iter()
            .map(|rule| match rule {
                Allowed::Here(path) => path.display().to_string(),
                Allowed::On(held) => format!("{}:{}", held.label, held.path),
                Allowed::Anywhere(folder) => {
                    format!("{folder} on any server already signed in to")
                }
                Allowed::In(held) => held.address(),
            })
            .collect()
    }

    pub fn allow(&mut self, path: &str) {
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
        self.folders.is_empty()
            && self.files.is_empty()
            && self.remote.is_empty()
            && self.cloud.is_empty()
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
            location: Location::ThisComputer,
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
        if let Some((bucket, path)) = Bucket::parse(log).transpose()? {
            unchosen(&bucket)?;
            let file = every(&path).unwrap_or(&path);
            return match self.cloud.iter().position(|root| root.holds(&bucket, file)) {
                Some(root) => Ok(Found::Cloud { root, path }),
                None => Err(outside(Path::new(log))),
            };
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
            [] if !self.remote.is_empty() || !self.cloud.is_empty() => Ok(Found::Name(log.into())),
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

fn unchosen(bucket: &Bucket) -> Result<(), String> {
    if bucket.access == SignInBy::Computer && bucket.region.is_empty() && bucket.endpoint.is_empty()
    {
        return Ok(());
    }
    Err("Only the user chooses how to sign in and which endpoint to use, in pulse-mcp’s arguments. Give the address without the part from ? on.".into())
}

fn not_allowed(location: &str) -> String {
    let typed = if location.contains([' ', '*']) {
        format!("\"{location}\"")
    } else {
        location.into()
    };
    format!(
        "pulse-mcp isn’t allowed to add {location}. To allow it, the user can add --allow {typed} to its arguments, or put it under the places Claude may add in the extension’s settings, then restart it."
    )
}

fn outside(path: &Path) -> String {
    format!(
        "{} is outside what pulse-mcp may read. It reads only the files, folders, servers and buckets in its arguments; list_logs shows them.",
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
    fn cloud_folders_keep_the_users_sign_in_and_stay_inside_their_rules() {
        let client = SshClient::at(Path::new("/nonexistent"), "me");
        let access = Access::new(
            &["s3://acme-logs/api?profile=ops".into()],
            &[],
            &["gs://other-logs".into()],
            &["s3://acme-logs/web?endpoint=http://store.invalid".into()],
            &client,
        )
        .unwrap();
        assert_eq!(access.cloud.len(), 2);
        let asked = |location: &str| match access.wanted(location, &client, "mcp") {
            Ok(Adding::Cloud { held, new }) => {
                format!("{} {new} {:?}", held.address(), held.bucket.access)
            }
            Ok(_) => "something else".into(),
            Err(problem) => problem,
        };
        assert_eq!(
            asked("s3://acme-logs/api/production/"),
            "s3://acme-logs/api/production false Profile(\"ops\")"
        );
        assert_eq!(
            asked("s3://acme-logs/web/today/*"),
            "s3://acme-logs/web/today true Computer"
        );
        for refused in [
            "s3://acme-logs",
            "s3://acme-logs/apix",
            "s3://acme-logs/secrets",
            "gs://acme-logs/web",
        ] {
            assert!(asked(refused).contains("isn’t allowed"), "{refused}");
        }
        for tricked in [
            "s3://acme-logs/web?endpoint=http://attacker.invalid",
            "s3://acme-logs/api?key-file=/etc/passwd",
        ] {
            assert!(
                asked(tricked).contains("Only the user chooses"),
                "{tricked}"
            );
        }
        assert!(asked("s3://acme-logs/web/../secrets").contains("should look like"));

        let found = |log: &str| match access.find(log) {
            Ok(Found::Cloud { root, path }) => format!("{root} {path}"),
            Ok(_) => "something else".into(),
            Err(problem) => problem,
        };
        assert_eq!(found("s3://acme-logs/api/app.log"), "0 api/app.log");
        assert_eq!(found("s3://acme-logs/api/*"), "0 api/*");
        assert_eq!(found("gs://other-logs/*"), "1 *");
        for refused in [
            "s3://acme-logs/web/app.log",
            "s3://acme-logs/*",
            "s3://acme-logs/apix/app.log",
        ] {
            assert!(found(refused).contains("outside"), "{refused}");
        }
        for tricked in [
            "s3://acme-logs/api/app.log?public",
            "s3://acme-logs/api/app.log?endpoint=http://attacker.invalid",
        ] {
            assert!(
                found(tricked).contains("Only the user chooses"),
                "{tricked}"
            );
        }
        assert_eq!(found("s3://acme-logs/api/odd?name"), "0 api/odd?name");
        for text in [
            "s3://acme-logs?key=AKIA1&region=eu-west-1&endpoint=http://localhost:9000",
            "az://acct/logs?key",
            "gs://logs?key-file=/keys/reader.json",
            "s3://logs?profile=ops",
            "gs://logs?public",
            "gs://logs",
        ] {
            let held = CloudRoot::parse(text).unwrap().unwrap();
            assert_eq!(held.sign_in_address(), text);
            assert_eq!(
                held.takes_a_key(),
                text.contains("?key") && !text.contains("key-file")
            );
        }
        assert_eq!(access.places(), ["s3://acme-logs/web"]);
        for wrong in ["s3://", "az://account"] {
            let wrong = [wrong.to_string()];
            assert!(
                Access::new(&wrong, &[], &[], &[], &client).is_err(),
                "{wrong:?}"
            );
            assert!(
                Access::new(&[], &[], &wrong, &[], &client).is_err(),
                "{wrong:?}"
            );
            assert!(
                Access::new(&[], &[], &[], &wrong, &client).is_err(),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn only_allowed_places_can_be_added() {
        let home = std::env::temp_dir().join(format!("pulse_mcp-allow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join("more/app")).unwrap();
        fs::create_dir_all(home.join("elsewhere")).unwrap();
        fs::write(home.join("more/app/web.log"), "x\n").unwrap();
        fs::write(home.join("elsewhere/key"), "x\n").unwrap();
        symlink(home.join("elsewhere/key"), home.join("more/app/trick.log")).unwrap();
        let home = fs::canonicalize(&home).unwrap();
        let client = SshClient::at(&home, "me");
        let rules = [
            "me@box.invalid:/var/log".to_string(),
            "*:/srv/logs".to_string(),
            home.join("more").to_string_lossy().into_owned(),
        ];
        let mut access = Access::new(&[], &[], &[], &rules, &client).unwrap();
        let asked = |access: &Access, location: &str| match access.wanted(location, &client, "mcp")
        {
            Ok(Adding::Server { held, new }) => format!("{}:{} {new}", held.label, held.path),
            Ok(Adding::Folder { new, .. }) => format!("folder {new}"),
            Ok(Adding::File { new, .. }) => format!("file {new}"),
            Ok(Adding::Cloud { held, new }) => format!("{} {new}", held.address()),
            Err(problem) => problem,
        };

        assert_eq!(
            asked(&access, "me@box.invalid:/var/log/app/"),
            "me@box.invalid:/var/log/app true"
        );
        for refused in ["root@box.invalid:/var/log", "me@box.invalid:/var/lib"] {
            let said = asked(&access, refused);
            assert!(said.contains(&format!("--allow {refused} ")), "{said}");
        }
        for unclear in ["me@box.invalid:/var/log/../lib", "*:/srv/logs", "logs/app"] {
            let said = asked(&access, unclear);
            assert!(said.contains("isn’t a full path"), "{said}");
        }

        let said = asked(&access, "me@new.invalid:/srv/logs/a");
        assert!(said.contains("`mcp login me@new.invalid`"), "{said}");
        fs::write(
            home.join(".ssh/known_hosts"),
            "new.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIINnuzRPJthyYLZlWIgKYtR+blwXcqyddlF0HGMVtKCM\n",
        )
        .unwrap();
        assert_eq!(
            asked(&access, "me@new.invalid:/srv/logs/a"),
            "me@new.invalid:/srv/logs/a true"
        );
        assert!(asked(&access, "me@new.invalid:/etc").contains("isn’t allowed"));

        let here = |path: &str| home.join(path).to_string_lossy().into_owned();
        assert_eq!(asked(&access, &here("more/app")), "folder true");
        assert_eq!(asked(&access, &here("more/app/web.log")), "file true");
        for refused in ["more/app/trick.log", "elsewhere", "elsewhere/key"] {
            let said = asked(&access, &here(refused));
            assert!(said.contains("isn’t allowed"), "{refused}: {said}");
        }
        access.allow(&here("more"));
        assert_eq!(asked(&access, &here("more/app")), "folder false");
        assert_eq!(asked(&access, &here("more/app/web.log")), "file false");

        for wrong in ["me@*:/var/log", "*:22:/var", "web1:logs"] {
            let rules = [wrong.to_string()];
            assert!(
                Access::new(&[], &[], &[], &rules, &client).is_err(),
                "{wrong}"
            );
        }
        fs::remove_dir_all(home).unwrap();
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
