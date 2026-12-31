use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use pulse_cloud::CloudClient;
use pulse_core::{
    Answer, Bucket, Change, Clock, Counts, EVERY_FILE, FileInfo, FileSet, Filter, Keeper, Line,
    LineId, Load, Location, Overview, Problem, ProblemKind, ProjectId, Server, SessionId, SourceId,
    Status, Workspace,
};
use pulse_engine::{Command, Engine, Parts, Update, WINDOW};
use pulse_sources::LocalFiles;
use pulse_ssh::{Keyring, Remembering, SshClient};
use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};

use crate::{
    KEYCHAIN,
    access::{Key, SetRef},
};

const QUICK: Duration = Duration::from_secs(20);
const LOADING: Duration = Duration::from_secs(45);
const PATIENCE: Duration = Duration::from_secs(50);
const MOST_SEARCHES: usize = 4;
const MOST_VIEWS: usize = 4;
const MOST_PROBLEMS: usize = 5;

pub struct Page {
    pub lines: Vec<Arc<Line>>,
    pub total: usize,
    pub counts: Counts,
}

pub struct Listing {
    pub folders: Vec<String>,
    pub sets: Vec<FileSet>,
}

pub struct Opened {
    pub session: SessionId,
    pub sets: Vec<SetRef>,
    pub sources: Vec<SourceId>,
    pub ready: bool,
    pub problems: Vec<String>,
    _in_use: Arc<()>,
}

struct Unsaved {
    servers: Vec<Server>,
    buckets: Vec<Bucket>,
}

impl Keeper for Unsaved {
    fn load(&mut self) -> Result<Workspace, Problem> {
        Ok(Workspace {
            servers: self.servers.clone(),
            buckets: self.buckets.clone(),
            ..Workspace::default()
        })
    }

    fn save(&mut self, _: &Workspace) -> Result<(), Problem> {
        Ok(())
    }
}

#[derive(Default)]
struct Heard {
    ready: bool,
    overview: Option<Arc<Overview>>,
    statuses: HashMap<SourceId, Status>,
    problems: Vec<Problem>,
    loaded_earlier: u64,
}

impl Heard {
    fn trouble(&mut self, problem: Problem) {
        if self.problems.len() < MOST_PROBLEMS && !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
    }
}

#[derive(Default)]
struct Held {
    workspace: Arc<Workspace>,
    opened: HashMap<u64, SessionId>,
    sessions: HashMap<SessionId, Heard>,
    wanted: HashSet<u64>,
    pages: HashMap<u64, Page>,
    listing: Option<(Location, String)>,
    folder: Option<Result<Listing, Problem>>,
    joining: Option<String>,
    joined: Option<Result<(), Problem>>,
    asked: bool,
}

impl Held {
    fn take(&mut self, update: Update) {
        match update {
            Update::Workspace(workspace) => self.workspace = workspace,
            Update::Opened { request, session } => {
                self.opened.insert(request, session);
                self.sessions.entry(session).or_default();
            }
            Update::Ready(session) => {
                if let Some(heard) = self.sessions.get_mut(&session) {
                    heard.ready = true;
                }
            }
            Update::Page {
                request,
                lines,
                total,
                counts,
                ..
            } => {
                if self.wanted.remove(&request) {
                    self.pages.insert(
                        request,
                        Page {
                            lines,
                            total,
                            counts,
                        },
                    );
                }
            }
            Update::Overview { session, overview } => {
                if let Some(heard) = self.sessions.get_mut(&session) {
                    heard.overview = Some(overview);
                }
            }
            Update::Status {
                session,
                source,
                status,
            } => {
                if let Some(heard) = self.sessions.get_mut(&session) {
                    heard.statuses.insert(source, status);
                }
            }
            Update::LoadingEarlier {
                session,
                loading: false,
            } => {
                if let Some(heard) = self.sessions.get_mut(&session) {
                    heard.loaded_earlier += 1;
                }
            }
            Update::Problem {
                session: Some(session),
                problem,
            }
            | Update::ConnectFailed {
                session, problem, ..
            } => {
                if let Some(heard) = self.sessions.get_mut(&session) {
                    heard.trouble(problem);
                }
            }
            Update::Connected(name) if self.joining.as_ref() == Some(&name) => {
                self.joined = Some(Ok(()));
            }
            Update::Problem {
                session: None,
                problem,
            } if self.joining.is_some() && self.joined.is_none() => {
                self.joined = Some(Err(problem));
            }
            Update::Problem {
                session: None,
                problem,
            } if self.listing.is_some() && self.folder.is_none() => {
                self.folder = Some(Err(problem))
            }
            Update::Folder {
                location,
                folder,
                folders,
                sets,
            } if self
                .listing
                .as_ref()
                .is_some_and(|(at, inside)| *at == location && *inside == folder) =>
            {
                self.folder = Some(Ok(Listing { folders, sets }));
            }
            _ => {}
        }
    }
}

struct Search {
    session: SessionId,
    asked: String,
    request: u64,
    waiting: Arc<()>,
}

struct View {
    keys: Vec<Key>,
    session: SessionId,
    project: ProjectId,
    sources: Vec<SourceId>,
    used: u64,
    in_use: Arc<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn stuck() -> String {
    "The log engine didn’t respond. Try again.".into()
}

pub fn deadline() -> Instant {
    Instant::now() + PATIENCE
}

fn unanswered(server: &str) -> Problem {
    Problem::new(
        ProblemKind::Unreachable,
        format!("{server} didn’t answer in time."),
        "Try again.",
    )
}

pub struct Hub {
    commands: async_channel::Sender<Command>,
    engine: Mutex<Option<Engine>>,
    held: Arc<Mutex<Held>>,
    changed: watch::Receiver<u64>,
    views: tokio::sync::Mutex<Vec<View>>,
    searches: Mutex<Vec<Search>>,
    browsing: tokio::sync::Mutex<()>,
    next: AtomicU64,
    server_load: Load,
}

impl Hub {
    pub fn start(
        zone: Clock,
        servers: Vec<Server>,
        buckets: Vec<Bucket>,
        server_lines: Option<usize>,
    ) -> Self {
        let client = Remembering::new(SshClient::new(), Arc::new(Keyring::new(KEYCHAIN)));
        let clouds = CloudClient::new(Arc::new(pulse_cloud::Keyring::new(KEYCHAIN)));
        let engine = Engine::start(Parts {
            this_computer: Arc::new(LocalFiles::new()),
            servers: Arc::new(client.without_saving()),
            clouds: Arc::new(clouds.without_saving()),
            formats: pulse_parsers::built_in(zone),
            zone,
            keeper: Box::new(Unsaved { servers, buckets }),
            diagnostics: None,
            window: WINDOW,
        });
        let held = Arc::new(Mutex::new(Held::default()));
        let (told, changed) = watch::channel(0);
        let (updates, commands) = (engine.updates.clone(), engine.commands.clone());
        let shared = held.clone();
        thread::spawn(move || {
            while let Ok(update) = updates.recv_blocking() {
                if let Update::Question { id, .. } = &update {
                    lock(&shared).asked = true;
                    let _ = commands.try_send(Command::Answer {
                        question: *id,
                        answer: Answer::Cancel,
                    });
                }
                lock(&shared).take(update);
                told.send_modify(|count| *count += 1);
            }
        });
        Self {
            commands: engine.commands.clone(),
            engine: Mutex::new(Some(engine)),
            held,
            changed,
            views: tokio::sync::Mutex::default(),
            searches: Mutex::default(),
            browsing: tokio::sync::Mutex::default(),
            next: AtomicU64::new(1),
            server_load: server_lines.map_or(Load::Everything, Load::LastLines),
        }
    }

    pub fn stop(&self) {
        if let Some(engine) = lock(&self.engine).take() {
            engine.stop(Duration::from_secs(3));
        }
    }

    fn send(&self, command: Command) {
        let _ = self.commands.try_send(command);
    }

    fn tick(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    async fn wait<T>(
        &self,
        longest: Duration,
        found: impl FnMut(&mut Held) -> Option<T>,
    ) -> Option<T> {
        self.wait_until(Instant::now() + longest, found).await
    }

    async fn wait_until<T>(
        &self,
        until: Instant,
        mut found: impl FnMut(&mut Held) -> Option<T>,
    ) -> Option<T> {
        let mut changed = self.changed.clone();
        loop {
            changed.borrow_and_update();
            let now = found(&mut lock(&self.held));
            if now.is_some() {
                return now;
            }
            if !matches!(timeout_at(until, changed.changed()).await, Ok(Ok(()))) {
                return found(&mut lock(&self.held));
            }
        }
    }

    pub fn asked_for_secrets(&self) -> bool {
        lock(&self.held).asked
    }

    pub async fn open(&self, mut sets: Vec<SetRef>, until: Instant) -> Result<Opened, String> {
        sets.sort_by_key(SetRef::key);
        sets.dedup_by(|a, b| a.key() == b.key());
        let keys: Vec<Key> = sets.iter().map(SetRef::key).collect();
        let (session, sources, in_use) = {
            let mut views = self.views.lock().await;
            if let Some(at) = views.iter().position(|view| view.keys == keys)
                && self.all_failed(views[at].session, &views[at].sources)
            {
                let view = views.remove(at);
                self.close(view);
            }
            if let Some(view) = views.iter_mut().find(|view| view.keys == keys) {
                view.used = self.tick();
                (view.session, view.sources.clone(), view.in_use.clone())
            } else {
                while views.len() >= MOST_VIEWS {
                    let idle = views
                        .iter()
                        .enumerate()
                        .filter(|(_, view)| Arc::strong_count(&view.in_use) == 1)
                        .min_by_key(|(_, view)| view.used)
                        .map(|(at, _)| at);
                    let Some(oldest) = idle else {
                        break;
                    };
                    let view = views.remove(oldest);
                    self.close(view);
                }
                let view = self.start_view(&sets, keys).await?;
                let started = (view.session, view.sources.clone(), view.in_use.clone());
                views.push(view);
                started
            }
        };
        let ready = self
            .wait_until(until, |held| {
                held.sessions
                    .get(&session)
                    .filter(|heard| heard.ready)
                    .map(|_| ())
            })
            .await
            .is_some();
        Ok(Opened {
            session,
            problems: self.problems(session, &sets, &sources),
            sets,
            sources,
            ready,
            _in_use: in_use,
        })
    }

    async fn start_view(&self, sets: &[SetRef], keys: Vec<Key>) -> Result<View, String> {
        lock(&self.held).asked = false;
        let name = format!("view {}", self.tick());
        self.send(Command::Change(Change::CreateProject(name.clone())));
        let project = self
            .wait(QUICK, |held| {
                held.workspace
                    .projects
                    .iter()
                    .find(|project| project.name == name)
                    .map(|project| project.id)
            })
            .await
            .ok_or_else(stuck)?;
        let paths: Vec<PathBuf> = sets
            .iter()
            .filter(|set| set.location == Location::ThisComputer)
            .map(|set| PathBuf::from(&set.file))
            .collect();
        if !paths.is_empty() {
            self.send(Command::AddFiles {
                project,
                paths,
                load: Load::Everything,
            });
        }
        let mut away: HashMap<&Location, Vec<FileSet>> = HashMap::new();
        for set in sets {
            if set.location == Location::ThisComputer {
                continue;
            }
            if set.name == EVERY_FILE {
                self.send(Command::AddFolder {
                    project,
                    location: set.location.clone(),
                    folder: set.folder.clone(),
                    load: self.server_load,
                });
                continue;
            }
            away.entry(&set.location).or_default().push(FileSet {
                name: set.name.clone(),
                format: None,
                covers: None,
                files: vec![FileInfo {
                    name: set.name.clone(),
                    path: set.file.clone(),
                    size: 0,
                    modified: None,
                    identity: None,
                    can_read: true,
                }],
            });
        }
        for (location, found) in away {
            self.send(Command::AddRemote {
                project,
                location: location.clone(),
                sets: found,
                load: self.server_load,
            });
        }
        let sources = self
            .wait(QUICK, |held| {
                sets.iter()
                    .map(|set| {
                        held.workspace
                            .sources_of(project)
                            .find(|source| {
                                source.location == set.location
                                    && source.folder == set.folder
                                    && source.name == set.name
                            })
                            .map(|source| source.id)
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .await
            .ok_or_else(|| "That log couldn’t be added.".to_string())?;
        let request = self.tick();
        self.send(Command::Open {
            request,
            project,
            sources: None,
            stream: true,
        });
        let session = self
            .wait(QUICK, |held| held.opened.remove(&request))
            .await
            .ok_or_else(stuck)?;
        Ok(View {
            keys,
            session,
            project,
            sources,
            used: self.tick(),
            in_use: Arc::new(()),
        })
    }

    fn close(&self, view: View) {
        self.send(Command::Close(view.session));
        for source in view.sources {
            self.send(Command::Change(Change::RemoveSource(source)));
        }
        self.send(Command::Change(Change::DeleteProject(view.project)));
        lock(&self.held).sessions.remove(&view.session);
        lock(&self.searches).retain(|search| {
            let keep = search.session != view.session;
            if !keep {
                self.drop_page(search.request);
            }
            keep
        });
    }

    fn drop_page(&self, request: u64) {
        let mut held = lock(&self.held);
        held.wanted.remove(&request);
        held.pages.remove(&request);
    }

    fn all_failed(&self, session: SessionId, sources: &[SourceId]) -> bool {
        let held = lock(&self.held);
        held.sessions.get(&session).is_some_and(|heard| {
            sources
                .iter()
                .all(|source| matches!(heard.statuses.get(source), Some(Status::Failed(_))))
        })
    }

    fn problems(&self, session: SessionId, sets: &[SetRef], sources: &[SourceId]) -> Vec<String> {
        let held = lock(&self.held);
        let Some(heard) = held.sessions.get(&session) else {
            return Vec::new();
        };
        let mut found: Vec<String> = sets
            .iter()
            .zip(sources)
            .filter_map(|(set, source)| match heard.statuses.get(source)? {
                Status::Failed(problem) => Some(format!("{}: {problem}", set.shown)),
                Status::Retrying { .. } => Some(format!(
                    "{}: can’t be reached yet. PulseReader keeps trying.",
                    set.shown
                )),
                _ => None,
            })
            .collect();
        for problem in &heard.problems {
            let said = problem.to_string();
            if !found.iter().any(|held| held.ends_with(&said)) {
                found.push(said);
            }
        }
        found
    }

    pub async fn page(
        &self,
        session: SessionId,
        asked: &str,
        filter: Filter,
        from: Option<LineId>,
        (before, after): (usize, usize),
        until: Instant,
    ) -> Result<Page, String> {
        let asked = format!("{asked} {from:?} {before} {after}");
        let (request, _waiting) = {
            let mut searches = lock(&self.searches);
            match searches
                .iter()
                .find(|search| search.session == session && search.asked == asked)
            {
                Some(search) => (search.request, search.waiting.clone()),
                None => {
                    while searches.len() >= MOST_SEARCHES {
                        let abandoned = searches
                            .iter()
                            .position(|search| Arc::strong_count(&search.waiting) == 1);
                        let Some(oldest) = abandoned else {
                            break;
                        };
                        let gone = searches.remove(oldest);
                        self.drop_page(gone.request);
                    }
                    let request = self.tick();
                    lock(&self.held).wanted.insert(request);
                    self.send(Command::Fetch {
                        session,
                        request,
                        filter,
                        from,
                        before,
                        after,
                    });
                    let waiting = Arc::new(());
                    searches.push(Search {
                        session,
                        asked,
                        request,
                        waiting: waiting.clone(),
                    });
                    (request, waiting)
                }
            }
        };
        let found = self
            .wait_until(until, |held| held.pages.remove(&request))
            .await;
        let Some(page) = found else {
            return Err("Still searching: this log is large. Call the same tool again with the same arguments to get the result.".into());
        };
        lock(&self.searches).retain(|search| search.request != request);
        if lock(&self.held).sessions.contains_key(&session) {
            Ok(page)
        } else {
            Err("That log was closed to make room for others. Ask again.".into())
        }
    }

    pub fn overview(&self, session: SessionId) -> Option<Arc<Overview>> {
        lock(&self.held).sessions.get(&session)?.overview.clone()
    }

    pub async fn load_earlier(&self, session: SessionId) -> bool {
        let seen = lock(&self.held)
            .sessions
            .get(&session)
            .map_or(0, |heard| heard.loaded_earlier);
        self.send(Command::LoadEarlier(session));
        self.wait(LOADING, |held| {
            held.sessions
                .get(&session)
                .filter(|heard| heard.loaded_earlier > seen)
                .map(|_| ())
        })
        .await
        .is_some()
    }

    pub async fn browse(&self, server: &str, folder: &str) -> Result<Vec<FileSet>, Problem> {
        let _one = self.browsing.lock().await;
        lock(&self.held).asked = false;
        let location = Location::Server(server.into());
        self.listed(location, server, folder)
            .await
            .map(|listing| listing.sets)
    }

    pub async fn look(&self, bucket: &Bucket, folder: &str) -> Result<Listing, Problem> {
        let _one = self.browsing.lock().await;
        lock(&self.held).asked = false;
        let location = Location::Cloud(bucket.name.clone());
        self.listed(location, &bucket.address(folder), folder).await
    }

    pub async fn reach(&self, server: Server, folder: &str) -> Result<Vec<FileSet>, Problem> {
        let _one = self.browsing.lock().await;
        let name = server.name.clone();
        {
            let mut held = lock(&self.held);
            held.asked = false;
            held.joining = Some(name.clone());
            held.joined = None;
        }
        self.send(Command::Connect(server));
        let joined = self.wait(LOADING, |held| held.joined.take()).await;
        lock(&self.held).joining = None;
        match joined {
            Some(Ok(())) => {
                let location = Location::Server(name.clone());
                self.listed(location, &name, folder)
                    .await
                    .map(|listing| listing.sets)
            }
            Some(Err(problem)) => Err(problem),
            None => Err(unanswered(&name)),
        }
    }

    async fn listed(
        &self,
        location: Location,
        label: &str,
        folder: &str,
    ) -> Result<Listing, Problem> {
        {
            let mut held = lock(&self.held);
            held.listing = Some((location.clone(), folder.into()));
            held.folder = None;
        }
        self.send(Command::Browse {
            location,
            folder: folder.into(),
        });
        let found = self.wait(LOADING, |held| held.folder.take()).await;
        lock(&self.held).listing = None;
        found.unwrap_or_else(|| Err(unanswered(label)))
    }
}
