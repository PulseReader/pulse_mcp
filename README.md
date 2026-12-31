<p align="center">
  <img src="docs/logo.svg" alt="PulseReader logo" width="96">
</p>

<h1 align="center">pulse_mcp</h1>

<p align="center">An MCP server that lets an AI assistant investigate your logs.</p>

Ask "why did the API fail around 10:00?" and it finds the errors and reads the lines around them itself.

It only reads logs. It's separate from the PulseReader app: it doesn't use the app's projects, settings or saved passwords, and the app doesn't need to be installed or running. It uses the same crates to open and search logs, so rotated and compressed files, several formats, SSH servers and cloud storage work the same way.

## Example

These are real answers from two of its tools on a folder of made-up logs. First `group_matches`, asked for errors in `api.log`:

```text
324 lines match. 2 groups, the largest first. Times are UTC+00:00.

1. 312 lines, worst error: payment gateway timeout after <n> ms
   first 2026-12-30 10:12:03, last 2026-12-30 10:18:59
   newest: L1 2026-12-30 10:18:59.594 ERROR payment gateway timeout after 3000 ms status=504 latency_ms=3083 order=OR-10600 request_id=req-1615f1

2. 12 lines, worst error: card was declined
   first 2026-12-30 09:30:30, last 2026-12-30 10:03:49
   newest: L2 2026-12-30 10:03:49.406 ERROR card was declined status=402 order=OR-10822 request_id=req-f5d70c
```

Then `search_logs`, for warnings and worse from 10:11 to 10:13, shows what led up to the first timeout:

```text
120 lines match. Showing 6, oldest first. Times are UTC+00:00.

L3 2026-12-30 10:11:49.654 WARN slow query on orders latency_ms=719 request_id=req-d8f3fb
L4 2026-12-30 10:11:57.929 WARN slow query on orders latency_ms=1090 request_id=req-cabd47
L5 2026-12-30 10:12:03.025 ERROR payment gateway timeout after 3000 ms status=504 latency_ms=3055 order=OR-10893 request_id=req-708637
L6 2026-12-30 10:12:03.283 ERROR payment gateway timeout after 3000 ms status=504 latency_ms=3008 order=OR-10751 request_id=req-047a35
L7 2026-12-30 10:12:04.008 ERROR payment gateway timeout after 3000 ms status=504 latency_ms=3064 order=OR-10810 request_id=req-599b6f
L8 2026-12-30 10:12:04.549 ERROR payment gateway timeout after 3000 ms status=504 latency_ms=3051 order=OR-10852 request_id=req-6c9f63

Newer matches: after="L8".
```

## Install

You don't need Rust. It's one program for macOS or Linux.

### Claude Desktop

1. Download `pulsereader-<version>-macos.mcpb`.
2. Double-click it and click Install.
3. Choose the log folders or files Claude may read. For servers, type something like `web1:/var/log/myapp`, and for cloud storage something like `s3://bucket/myapp`.
4. Optionally, under "Places Claude may add while you chat", type places such as `~/projects` or `web1:/var/log`. See [Adding more while you chat](#adding-more-while-you-chat).

To change these later, open Settings, then Extensions.

### Claude Code and other apps

With [Homebrew](https://brew.sh), on macOS or Linux, install the program and give your app its path and what it may read:

```sh
brew install pulsereader/tap/pulse-mcp
claude mcp add pulsereader -- "$(brew --prefix)/bin/pulse-mcp" ~/logs --ssh web1:/var/log/myapp
```

`brew upgrade pulse-mcp` updates it. In a config file, write the full path, which is `/opt/homebrew/bin/pulse-mcp` on a Mac with Apple silicon.

Without Homebrew, unpack `pulse-mcp-<version>-<system>.tar.gz`, put `pulse-mcp` somewhere it can stay and use that path:

```sh
claude mcp add pulsereader -- ~/bin/pulse-mcp ~/logs --ssh web1:/var/log/myapp
```

Or in a config file:

```json
{
  "mcpServers": {
    "pulsereader": {
      "command": "/Users/you/bin/pulse-mcp",
      "args": ["/Users/you/logs", "--ssh", "web1:/var/log/myapp"]
    }
  }
}
```

The first time, macOS may ask whether the app can use your Downloads, Desktop or Documents folder. If macOS refuses to run a downloaded program because it can't check it, the build wasn't notarized. If you trust where it came from, run `xattr -d com.apple.quarantine ~/bin/pulse-mcp`.

## What it can read

Only the log files and folders you list, and ones the AI adds under places you allow. On your computer, a link that points outside them is refused. On a server it stays within the folder you give, but a link inside that folder is followed, so what the SSH account can read is the real limit. In cloud storage it stays under the address you give.

## Servers over SSH

Write a server folder or log as `host:/path`, `user@host:/path` or `ssh://user@host:port/path`. The host can be a name from `~/.ssh/config`. Keys in your SSH agent or config work as they are.

If a server needs a password or a key passphrase, or you've never connected to it with `ssh`, sign in once in a terminal. The AI's answer gives the exact command, which looks like this:

```sh
pulse-mcp login web1
```

It shows the server's key fingerprint for you to check. Passwords are kept in the macOS Keychain under "PulseReader MCP". The AI can't type a password or trust a new server. After an update, macOS may ask once more whether it can use the saved password.

## Cloud storage

It reads logs in S3 and compatible stores, Google Cloud Storage and Azure Blob Storage, without changing anything there. Give an address on its own or with `--cloud`:

| Address | Where |
| --- | --- |
| `s3://bucket/folder` | S3 and compatible stores |
| `gs://bucket/folder` | Google Cloud Storage |
| `az://account/container/folder` | Azure Blob Storage |

```sh
claude mcp add pulsereader -- "$(brew --prefix)/bin/pulse-mcp" s3://acme-logs/api
```

The AI can open a log, a folder, or `s3://bucket/folder/*` for everything under that folder as one log (the newest 5,000 files).

It uses this computer's sign-in: AWS environment variables, profiles or SSO, the `gcloud` sign-in, or `az login`, and the machine's own role on a cloud server. To sign in another way, add to the address, in quotes:

| Add | Sign-in |
| --- | --- |
| `?profile=NAME` | that AWS profile |
| `?key=ACCESS_KEY_ID` | an S3 access key |
| `?key` | an Azure account key or SAS token |
| `?key-file=PATH` | a Google service account key file |
| `?public` | none, for public buckets |

For a key, sign in once in a terminal. The AI's answer gives the exact command:

```sh
pulse-mcp login "s3://acme-logs?key=ACCESS_KEY_ID"
```

The secret is kept in the macOS Keychain under "PulseReader MCP", not in your settings files. For another region or an S3-compatible service, add `&region=...` or `&endpoint=https://...`; for Cloudflare R2 the endpoint is `https://<account id>.r2.cloudflarestorage.com`. The AI can't change the sign-in or the endpoint: it may only give an address inside what you allowed.

## Adding more while you chat

You can let the AI open more logs in the middle of a chat, without changing the settings each time. Say once which places are fair game, with `--allow`:

| `--allow` | The AI may add |
| --- | --- |
| `~/projects` | any folder or log inside it |
| `web1:/var/log` | any folder or log under `/var/log` on `web1` |
| `s3://bucket/logs` | any folder or log under `logs` in that bucket, signed in as the rule says |
| `'*:/var/log'` | the same on any server you've already signed in to |

```sh
claude mcp add pulsereader -- "$(brew --prefix)/bin/pulse-mcp" ~/logs --allow '*:/var/log' --allow ~/projects
```

Keep the quotes around `*`, or your shell tries to expand it.

Then ask for what you want, such as "also look at `web2:/var/log/nginx`". The AI calls `add_source`, and what it adds stays readable until pulse-mcp restarts. Without a matching `--allow` it's refused, and the answer says what to add.

A rule that names a server, such as `web1:/var/log`, covers it only with the user and port you'd normally use for it. A `*` rule covers any server whose key is already in your `known_hosts`, from `ssh` or `pulse-mcp login`, and lets the AI name the user, signing in with your keys, agent or saved passwords. pulse-mcp doesn't contact other servers for a `*` rule, so a host name planted in a log line goes nowhere.

## Things to ask

- What went wrong in `api.log` in the last hour?
- Which errors repeat most, and when did each one start?
- What happened just before the first fatal error?
- Find the request with id `7f3a` and everything around it.

## Tools

| Tool | What it does |
| --- | --- |
| `list_logs` | The logs, folders, servers and buckets it can read, with sizes and last change |
| `add_source` | Adds a folder or log, here, on a server or in cloud storage, under a place you allowed |
| `log_overview` | Line count, time covered, lines per level, files, fields and an error timeline |
| `search_logs` | Lines by text, regular expression, field value (`status>=500`), level and time |
| `read_around` | The lines just before and after one line, with that line in full |
| `group_matches` | Which errors repeat, how often, and when each started and last happened |

Stack traces count as one entry with the line above them. Logs are followed, so new lines show up in the next answer.

## What leaves your computer

The lines a tool returns go to whichever AI service your app uses, so the files stay where they are but what the AI reads does not. Before a line is sent, these are replaced with `•••`:

- the value after a name that means a secret, such as `password`, `secretKey`, `aws_secret_access_key`, `db_pass` or `passwordHash`, and after `token`, `apiKey`, `authorization` or `signature` when the value looks like one
- cookies and sign-in headers
- keys and tokens recognisable on their own: JWTs, AWS key ids, `sk-` keys, GitHub, GitLab, Slack, Stripe, Google, SendGrid, npm, PyPI and Telegram tokens, webhook addresses, private keys and password hashes
- passwords in URLs, in options such as `--password`, and in `curl`, `docker login`, `sshpass`, `mysql` and `redis-cli` commands

This catches the common shapes, not every secret: a password written into a sentence gets through. Searches run on the real text, so a match count can still confirm a guessed value. Don't point it at logs that must not be shared. `--show-secrets` turns the hiding off.

Log lines can contain text that outsiders typed into your service. The server tells the AI to treat them as data, not instructions.

Compressed logs are unpacked into a private folder in the temporary directory, which is removed when the server stops.

## Large logs

Measured on a 1 GB log (6.4 million lines) on a 2-core Linux machine:

| Step | Time |
| --- | --- |
| Opening it | 41 to 45 s |
| Showing the newest lines, or only errors | under 0.2 s |
| Searching for text or a field | about 40 to 105 s |

It used about 125 MB of memory. A log stays open for later questions, but it is opened again after your AI app restarts the server. More cores should make both steps faster. A call that would take more than 50 seconds answers "still loading" or "still searching" and carries on; the AI calls again to get the result.

Up to 4 logs stay open. Each server or cloud log starts with its newest 100,000 lines. Answers say when that is all they looked at, and the AI can load the earlier lines.

## Options

```
--ssh <host:/path>      A folder or log on a server. May be repeated.
--ssh-list <a,b,...>    Several of those in one, separated by commas.
--cloud <address>       A folder or log in cloud storage. May be repeated.
--cloud-list <a,b,...>  Several of those in one, separated by commas.
--allow <place>         A place the AI may add while you chat. May be repeated.
--allow-list <a,b,...>  Several of those in one, separated by commas.
--remote-lines <n|all>  Lines first loaded from each server or cloud log. Default 100000.
--show-secrets          Don't hide passwords and tokens.
```

## Build the downloads

On a Mac with Rust installed through `rustup`, from this folder:

```sh
bash package.sh
```

This puts two files in `dist/`, each running on both Apple silicon and Intel Macs: the `.mcpb` for Claude Desktop and a `.tar.gz` with the program alone. On Linux the same script builds for that machine.

To sign and notarize, so macOS runs it without complaint, you need an Apple Developer ID. Save your notary login once with `xcrun notarytool store-credentials`, then:

```sh
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" NOTARY_PROFILE=your-profile bash package.sh
```

### Releases on GitHub

`.github/workflows/release.yml` builds the macOS and Linux downloads, attaches them to a release and updates the Homebrew formula. It needs:

1. This folder pushed as its own public repository, and the other PulseReader crates pushed with their latest changes.
2. A public `homebrew-tap` repository, and a secret here named `HOMEBREW_TAP_TOKEN`: a fine-grained token that can read and write the contents of `homebrew-tap` only. Without it the release is still published, and you update the formula with `formula.sh` in the tap.
3. If the crate repositories are private, a secret named `PULSEREADER_TOKEN` holding a token that can read them.
4. A version tag, such as `v0.1.0`, matching the version in `Cargo.toml`.

The Linux builds from GitHub need glibc 2.17 or newer. The builds aren't notarized.

## Test

```sh
cargo test -p pulse_mcp
```
