use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use serde_json::{Value, json};

struct Client {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    sent: u64,
    version: Option<&'static str>,
}

impl Client {
    fn start(args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pulse-mcp"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
            sent: 0,
            version: None,
        }
    }

    fn send(&mut self, message: Value) {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{message}").unwrap();
        input.flush().unwrap();
    }

    fn request(&mut self, method: &str, mut params: Value) -> Value {
        self.sent += 1;
        if let Some(version) = self.version {
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {},
            });
        }
        let id = self.sent;
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let mut line = String::new();
            assert!(
                self.output.read_line(&mut line).unwrap() > 0,
                "server closed"
            );
            let message: Value = serde_json::from_str(&line).unwrap();
            if message["id"] == id {
                return message;
            }
        }
    }

    fn call(&mut self, name: &str, arguments: Value) -> (bool, String) {
        let reply = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        let result = &reply["result"];
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        (result["isError"] == true, text.to_string())
    }

    fn finish(mut self) {
        drop(self.input.take());
        assert!(self.child.wait().unwrap().success());
    }
}

fn logs(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("pulse_mcp-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("logs")).unwrap();
    fs::write(
        base.join("logs/api.log.1"),
        "{\"ts\":\"2026-12-22T09:00:00Z\",\"level\":\"info\",\"msg\":\"started\",\"status\":200}\n",
    )
    .unwrap();
    fs::write(
        base.join("logs/api.log"),
        concat!(
            "{\"ts\":\"2026-12-22T09:05:00Z\",\"level\":\"error\",\"msg\":\"timeout after 3000ms\",\"status\":504,\"password\":\"hunter2\"}\n",
            "{\"ts\":\"2026-12-22T09:06:00Z\",\"level\":\"error\",\"msg\":\"timeout after 5000ms\",\"status\":504}\n",
        ),
    )
    .unwrap();
    fs::write(
        base.join("logs/job.log"),
        concat!(
            "2026-12-22 09:05:00 INFO job 1 done\n",
            "2026-12-22 09:06:00 INFO job 2 done\n",
            "2026-12-22 09:07:00 ERROR job 3 died\n",
            "Traceback (most recent call last):\n",
            "  File \"job.py\", line 3\n",
            "KeyError: 'id'\n",
        ),
    )
    .unwrap();
    fs::write(base.join("outside.log"), "not yours\n").unwrap();
    base
}

#[test]
fn an_older_client_can_investigate_and_stays_inside_the_folder() {
    let base = logs("legacy");
    let folder = base.join("logs");
    let mut client = Client::start(&[folder.to_str().unwrap()]);
    let hello = client.request(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
    );
    assert_eq!(hello["result"]["serverInfo"]["name"], "pulse-mcp");
    client.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));

    let tools = client.request("tools/list", json!({}));
    let mut names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .inspect(|tool| {
            assert_eq!(
                tool["annotations"]["readOnlyHint"],
                tool["name"] != "add_source"
            )
        })
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "add_source",
            "group_matches",
            "list_logs",
            "log_overview",
            "read_around",
            "search_logs"
        ]
    );

    let (failed, listed) = client.call("list_logs", json!({}));
    assert!(
        !failed && listed.contains("api.log") && listed.contains("2 files"),
        "{listed}"
    );

    let (failed, overview) = client.call("log_overview", json!({ "log": "api.log" }));
    assert!(!failed, "{overview}");
    assert!(
        overview.contains("3 lines from") && overview.contains("2 error, 1 info"),
        "{overview}"
    );

    let (failed, found) = client.call(
        "search_logs",
        json!({ "log": "api.log", "query": "status>=500" }),
    );
    assert!(!failed && found.contains("2 lines match"), "{found}");
    assert!(
        found.contains("password=•••") && !found.contains("hunter2"),
        "{found}"
    );

    let (failed, around) = client.call(
        "read_around",
        json!({ "log": "api.log", "line": "L1", "before": 5 }),
    );
    assert!(
        !failed && around.contains("> L1") && around.contains("started"),
        "{around}"
    );
    assert!(!around.contains("hunter2"), "{around}");

    let (failed, groups) = client.call("group_matches", json!({ "log": "api.log" }));
    assert!(
        !failed && groups.contains("2 lines, worst error: timeout after <n>ms"),
        "{groups}"
    );

    let (failed, trace) = client.call("group_matches", json!({ "log": "job.log" }));
    assert!(
        !failed && trace.contains("1 entry, worst error: job <n> died … KeyError: 'id'"),
        "{trace}"
    );

    for refused in [
        base.join("outside.log"),
        base.join("logs/../outside.log"),
        PathBuf::from("/etc/hosts"),
    ] {
        let (failed, said) = client.call("log_overview", json!({ "log": refused }));
        assert!(failed && said.contains("outside"), "{said}");
    }

    client.finish();
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn places_the_user_allowed_can_be_added_while_chatting() {
    let base = logs("adding");
    let more = base.join("more");
    fs::create_dir_all(more.join("svc")).unwrap();
    fs::write(
        more.join("svc/web.log"),
        "2026-12-22 10:00:00 ERROR upstream refused\n",
    )
    .unwrap();
    let folder = base.join("logs");
    let mut client = Client::start(&[folder.to_str().unwrap(), "--allow", more.to_str().unwrap()]);
    client.request(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
    );
    client.send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));

    let (failed, listed) = client.call("list_logs", json!({}));
    assert!(
        !failed && !listed.contains("web.log") && listed.contains("add_source can also add"),
        "{listed}"
    );
    let (failed, said) = client.call("log_overview", json!({ "log": more.join("svc/web.log") }));
    assert!(failed && said.contains("outside"), "{said}");
    for refused in [base.join("outside.log"), PathBuf::from("/etc")] {
        let (failed, said) = client.call("add_source", json!({ "location": refused }));
        assert!(failed && said.contains("--allow"), "{said}");
    }

    let (failed, added) = client.call("add_source", json!({ "location": more.join("svc") }));
    assert!(
        !failed && added.starts_with("Added.") && added.contains("web.log"),
        "{added}"
    );
    let (failed, found) = client.call(
        "search_logs",
        json!({ "log": "web.log", "query": "refused" }),
    );
    assert!(!failed && found.contains("upstream refused"), "{found}");
    let (failed, again) = client.call(
        "add_source",
        json!({ "location": more.join("svc/web.log") }),
    );
    assert!(
        !failed && again.starts_with("That can already be read."),
        "{again}"
    );
    let (_, listed) = client.call("list_logs", json!({}));
    assert!(listed.contains("web.log"), "{listed}");

    client.finish();
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn a_newer_client_is_answered_without_a_handshake() {
    let base = logs("stateless");
    let file = base.join("logs/api.log");
    let mut client = Client::start(&[file.to_str().unwrap()]);
    client.version = Some("2026-07-28");
    let hello = client.request("server/discover", json!({}));
    assert!(
        hello["result"]["supportedVersions"]
            .as_array()
            .is_some_and(|versions| versions.iter().any(|version| version == "2026-07-28")),
        "{hello}"
    );
    let (failed, found) = client.call(
        "search_logs",
        json!({ "log": "api.log", "query": "started" }),
    );
    assert!(!failed && found.contains("1 line matches"), "{found}");
    let (failed, said) = client.call("search_logs", json!({ "log": "job.log" }));
    assert!(
        failed && said.contains("outside") || said.contains("no log called"),
        "{said}"
    );
    client.finish();
    fs::remove_dir_all(base).unwrap();
}
