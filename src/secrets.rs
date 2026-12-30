use std::{borrow::Cow, sync::LazyLock};

use pulse_core::without_codes;
use regex::{Captures, Regex};

pub const HIDDEN: &str = "•••";

const PLACEHOLDERS: [&str; 17] = [
    "null",
    "none",
    "nil",
    "true",
    "false",
    "undefined",
    "redacted",
    "filtered",
    "hidden",
    "masked",
    "not",
    "missing",
    "empty",
    "required",
    "invalid",
    "expired",
    "incorrect",
];

const COOKIE_SETTINGS: [&str; 9] = [
    "path",
    "domain",
    "expires",
    "max-age",
    "samesite",
    "secure",
    "httponly",
    "priority",
    "partitioned",
];

macro_rules! pattern {
    ($name:ident, $text:expr) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($text).expect("a built-in pattern is wrong"));
    };
}

pattern!(
    NAMED,
    r#"([A-Za-z0-9_.\-@]+)(\\?["']?[ \t]*(?:=>|:=|[:=])[ \t]*)"#
);
pattern!(SCHEME, r"(?i)^(?:bearer|basic|token|apikey|digest)[ \t]+");
pattern!(NEXT_FIELD, r"^[A-Za-z0-9_.\-]+=[^=\s]");
pattern!(
    ELEMENT,
    r"<([A-Za-z][A-Za-z0-9_.:\-]*)(?:\s[^<>]*)?>([^<>]+)</"
);
pattern!(
    FLAG,
    r#"(?i)((?:^|[ \t])--?(?:password|passwd|secret|client-secret|token|access-token|auth-token|api-?key)[ \t]+)(?:"([^"\n]+)"|'([^'\n]+)'|([^\s"'\-][^\s"']*))"#
);
pattern!(
    CURL_USER,
    r#"(\bcurl\b[^\n]*?[ \t](?:-u|--user)[ \t=]+["']?[^\s:"']+:)[^\s"']+"#
);
pattern!(
    COMMAND_PASSWORD,
    r#"(\b(?:sshpass[ \t]+-p[ \t]*|docker[ \t]+login\b[^\n]*?[ \t]-p[ \t]+|redis-cli\b[^\n]*?[ \t]-a[ \t]+|mysql(?:dump|admin)?\b[^\n]*?[ \t]-p))(?:'[^'\n]*'|"[^"\n]*"|[^\s\-'"]\S*)"#
);
pattern!(
    CRYPT,
    r"\$(?:2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{53}|argon2(?:id|i|d)\$[A-Za-z0-9+/=,$\-]+|[156]\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22,86})"
);
pattern!(BEARER, r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]{8,}");
pattern!(
    JWT,
    r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"
);
pattern!(AWS_KEY, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b");
pattern!(
    ISSUED,
    r"(?x)\b(?:
          gh[pousr]_[A-Za-z0-9]{16,}
        | github_pat_[A-Za-z0-9_]{22,}
        | glpat-[A-Za-z0-9_\-]{20,}
        | xox[abposr]-[A-Za-z0-9\-]{10,}
        | (?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}
        | AIza[0-9A-Za-z_\-]{35}
        | ya29\.[0-9A-Za-z_\-]{20,}
        | SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}
        | npm_[A-Za-z0-9]{36}
        | pypi-[A-Za-z0-9_\-]{50,}
        | (?:bot)?[0-9]{8,10}:AA[A-Za-z0-9_\-]{30,}
    )"
);
pattern!(SK_KEY, r"\bsk-[A-Za-z0-9_\-]{32,}");
pattern!(
    WEBHOOK,
    r"(hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/)[A-Za-z0-9_\-/]+"
);
pattern!(
    URL_PASSWORD,
    r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]*:)[^/\s@]+@"
);
pattern!(
    PRIVATE_KEY,
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----|\z)"
);
pattern!(
    KEY_BODY,
    r"(?m)^[ \t]*[A-Za-z0-9+][A-Za-z0-9+/]{59,}={0,2}[ \t]*$"
);

#[derive(Clone, Copy, PartialEq)]
enum Name {
    Secret,
    Maybe,
    Cookie,
}

fn words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    for part in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        let bytes = part.as_bytes();
        let mut start = 0;
        for at in 1..bytes.len() {
            let (before, here) = (bytes[at - 1], bytes[at]);
            let next_is_lower = bytes.get(at + 1).is_some_and(u8::is_ascii_lowercase);
            if here.is_ascii_uppercase()
                && (before.is_ascii_lowercase()
                    || before.is_ascii_digit()
                    || (before.is_ascii_uppercase() && next_is_lower))
            {
                words.push(&part[start..at]);
                start = at;
            }
        }
        words.push(&part[start..]);
    }
    words
        .into_iter()
        .map(|word| {
            word.trim_end_matches(|c: char| c.is_ascii_digit())
                .to_ascii_lowercase()
        })
        .filter(|word| !word.is_empty())
        .collect()
}

fn kind(name: &str) -> Option<Name> {
    let words = words(name);
    let (last, before) = words.split_last()?;
    let last = last.as_str();
    let previous = before.last().map(String::as_str);
    let ends = |endings: &[&str]| endings.iter().any(|ending| last.ends_with(ending));
    if ends(&["cookie", "cookies"]) {
        return Some(Name::Cookie);
    }
    if ends(&[
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "secretkey",
        "privatekey",
        "secretaccesskey",
        "accountkey",
        "passwordhash",
        "pwhash",
    ]) {
        return Some(Name::Secret);
    }
    if last == "hash" && matches!(previous, Some("password" | "passwd" | "pwd")) {
        return Some(Name::Secret);
    }
    if last == "key"
        && (before
            .iter()
            .any(|word| word == "secret" || word == "private")
            || matches!(
                previous,
                Some("account" | "signing" | "encryption" | "master" | "shared")
            ))
    {
        return Some(Name::Secret);
    }
    if last == "pass"
        && matches!(
            previous,
            Some("db" | "mysql" | "pg" | "postgres" | "redis" | "smtp" | "ftp" | "admin" | "root")
        )
    {
        return Some(Name::Secret);
    }
    let maybe = ends(&[
        "token",
        "apikey",
        "accesskey",
        "authorization",
        "signature",
        "credential",
        "credentials",
    ]) || matches!(last, "pass" | "sig" | "auth")
        || (last == "key" && matches!(previous, Some("api" | "access" | "auth")));
    maybe.then_some(Name::Maybe)
}

fn worth_hiding(kind: Name, value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let bare = lower.trim_matches(['<', '>', '[', ']', '(', ')']);
    if value.is_empty()
        || PLACEHOLDERS.contains(&bare)
        || value
            .chars()
            .all(|c| matches!(c, '*' | '•' | 'x' | 'X' | '.' | '-'))
    {
        return false;
    }
    match kind {
        Name::Secret | Name::Cookie => true,
        Name::Maybe => {
            value.len() >= 20 || (value.len() >= 6 && value.bytes().any(|b| b.is_ascii_digit()))
        }
    }
}

fn working_folder(name: &str, value: &str) -> bool {
    matches!(name, "PWD" | "OLDPWD") && value.starts_with(['/', '~'])
}

pub fn field(name: &str, value: &str) -> bool {
    let value = &*without_codes(value);
    !working_folder(name, value)
        && kind(name).is_some_and(|kind| {
            worth_hiding(kind, value)
                || (SCHEME.is_match(value) && worth_hiding(Name::Secret, value))
        })
}

fn closing_quote(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (at, c) in text.char_indices().skip(1) {
        if c == '\n' || (c == quote && !escaped) {
            return Some(at);
        }
        escaped = c == '\\' && !escaped;
    }
    None
}

fn closing_bracket(text: &str) -> Option<usize> {
    let mut depth = 0;
    let mut quoted = None;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if c == '\n' {
            return Some(at);
        }
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' | '\'' if quoted.is_none() => quoted = Some(c),
            _ if quoted == Some(c) => quoted = None,
            _ if quoted.is_some() => {}
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

fn bare_end(rest: &str) -> usize {
    let mut chars = rest.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let closes =
            matches!(c, '}' | ']') && chars.peek().is_none_or(|(_, next)| !next.is_alphanumeric());
        if c.is_whitespace() || "\"',;&".contains(c) || closes {
            return at;
        }
    }
    rest.len()
}

fn value_span(rest: &str) -> (usize, usize) {
    let line = rest.find('\n').unwrap_or(rest.len());
    let mut first = rest.chars();
    match (first.next(), first.next()) {
        (Some('\\'), Some(quote @ ('"' | '\''))) => {
            let closing = format!("\\{quote}");
            (2, rest[2..].find(&closing).map_or(line, |end| 2 + end))
        }
        (Some(quote @ ('"' | '\'')), _) => (1, closing_quote(rest, quote).unwrap_or(line)),
        (Some('{' | '['), _) => (1, closing_bracket(rest).unwrap_or(line)),
        _ => (0, bare_end(rest)),
    }
}

fn after_scheme(rest: &str) -> Option<usize> {
    let end = SCHEME.find(rest)?.end();
    let (from, to) = value_span(&rest[end..]);
    let value = &rest[end..][from..to];
    let credential = !NEXT_FIELD.is_match(value)
        && (value.len() >= 20
            || value
                .bytes()
                .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase()));
    credential.then_some(end)
}

fn spaces(text: &str) -> usize {
    text.len() - text.trim_start_matches([' ', '\t']).len()
}

fn cookie_spans(rest: &str) -> Vec<(usize, usize)> {
    let (from, to) = if rest.starts_with(['"', '\'', '\\', '{', '[']) {
        value_span(rest)
    } else {
        (0, rest.find('\n').unwrap_or(rest.len()))
    };
    let region = &rest[from..to];
    if rest.starts_with(['{', '[']) {
        return if worth_hiding(Name::Cookie, region) {
            vec![(from, to)]
        } else {
            Vec::new()
        };
    }
    let until = |at: usize, stop: &dyn Fn(char) -> bool| {
        region[at..]
            .find(stop)
            .map_or(region.len(), |found| at + found)
    };
    let mut spans = Vec::new();
    let mut pairs = 0;
    let mut at = 0;
    loop {
        at += spaces(&region[at..]);
        let end = until(at, &|c| c.is_whitespace() || "=;,\"'".contains(c));
        let setting = COOKIE_SETTINGS.contains(&region[at..end].to_ascii_lowercase().as_str());
        at = end;
        if region[at..].starts_with('=') {
            at += 1;
            let quoted = region[at..].starts_with('"');
            at += usize::from(quoted);
            let end = until(at, &|c| {
                if setting {
                    c == ';'
                } else if quoted {
                    c == '"'
                } else {
                    c.is_whitespace() || ";,\"'".contains(c)
                }
            });
            if !setting && worth_hiding(Name::Cookie, &region[at..end]) {
                spans.push((from + at, from + end));
            }
            pairs += 1;
            at = end;
            if quoted && region[at..].starts_with('"') {
                at += 1;
            }
        }
        at += spaces(&region[at..]);
        if !region[at..].starts_with(';') {
            break;
        }
        at += 1;
    }
    if pairs == 0 {
        let (start, end) = value_span(region);
        if worth_hiding(Name::Cookie, &region[start..end]) {
            spans.push((from + start, from + end));
        }
    }
    spans
}

fn assigned(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut copied = 0;
    for found in NAMED.captures_iter(text) {
        let (Some(whole), Some(name), Some(separator)) = (found.get(0), found.get(1), found.get(2))
        else {
            continue;
        };
        if whole.start() < copied
            || (separator.as_str() == ":" && text[whole.end()..].starts_with(':'))
        {
            continue;
        }
        let Some(kind) = kind(name.as_str()) else {
            continue;
        };
        let scheme = after_scheme(&text[whole.end()..]);
        let at = whole.end() + scheme.unwrap_or(0);
        let rest = &text[at..];
        let spans = if kind == Name::Cookie {
            cookie_spans(rest)
        } else if rest.starts_with('{') && words(name.as_str()).last().is_some_and(|w| w == "auth")
        {
            Vec::new()
        } else {
            let (from, to) = value_span(rest);
            let value = &rest[from..to];
            let separator = separator.as_str();
            let next_field = from == 0
                && separator.ends_with([' ', '\t'])
                && separator.contains('=')
                && NEXT_FIELD.is_match(value);
            let kind = if scheme.is_some() { Name::Secret } else { kind };
            if next_field || working_folder(name.as_str(), value) || !worth_hiding(kind, value) {
                Vec::new()
            } else {
                vec![(from, to)]
            }
        };
        for (from, to) in spans {
            out.push_str(&text[copied..at + from]);
            out.push_str(HIDDEN);
            copied = at + to;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

fn random(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_uppercase())
        && text.bytes().any(|b| b.is_ascii_lowercase())
        && text.bytes().any(|b| b.is_ascii_digit())
}

fn when(found: &Captures, hide: bool) -> String {
    if hide { HIDDEN.into() } else { found[0].into() }
}

pub fn masked(text: &str) -> String {
    let text = without_codes(text);
    let text = PRIVATE_KEY.replace_all(&text, HIDDEN);
    let text = KEY_BODY.replace_all(&text, |found: &Captures| when(found, random(&found[0])));
    let text = assigned(&text);
    let text = ELEMENT.replace_all(&text, |found: &Captures| {
        let hide = kind(&found[1]).is_some_and(|kind| worth_hiding(kind, found[2].trim()));
        let (whole, value) = (&found[0], &found[2]);
        if hide {
            format!("{}{HIDDEN}</", &whole[..whole.len() - value.len() - 2])
        } else {
            whole.into()
        }
    });
    let text = FLAG.replace_all(&text, |found: &Captures| {
        let quote = match (found.get(2), found.get(3)) {
            (Some(_), _) => "\"",
            (_, Some(_)) => "'",
            _ => "",
        };
        format!("{}{quote}{HIDDEN}{quote}", &found[1])
    });
    let text = CURL_USER.replace_all(&text, "${1}•••");
    let text = COMMAND_PASSWORD.replace_all(&text, "${1}•••");
    let text = BEARER.replace_all(&text, "${1}•••");
    let text = JWT.replace_all(&text, HIDDEN);
    let text = AWS_KEY.replace_all(&text, HIDDEN);
    let text = ISSUED.replace_all(&text, HIDDEN);
    let text = CRYPT.replace_all(&text, HIDDEN);
    let text = SK_KEY.replace_all(&text, |found: &Captures| when(found, random(&found[0])));
    let text = WEBHOOK.replace_all(&text, "${1}•••");
    URL_PASSWORD.replace_all(&text, "${1}•••@").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(pairs: &[(&str, &str)]) {
        for (line, said) in pairs {
            assert_eq!(masked(line), *said, "{line}");
        }
    }

    #[test]
    fn secrets_named_in_a_line_are_hidden() {
        check(&[
            ("login password=hunter2 ok", "login password=••• ok"),
            (r#"{"client_secret":"abc"}"#, r#"{"client_secret":"•••"}"#),
            (
                "aws_secret_access_key=wJalrXUtnFEMIbPxRfiCYEXAMPLEKEY bad",
                "aws_secret_access_key=••• bad",
            ),
            ("SECRET_KEY=djangoValue123456", "SECRET_KEY=•••"),
            (
                "clientSecret=Zx9Qw8Er7Ty6 refused",
                "clientSecret=••• refused",
            ),
            (
                r#"{"accessToken":"abc123def456","dbPassword":"x y z","n":1}"#,
                r#"{"accessToken":"•••","dbPassword":"•••","n":1}"#,
            ),
            (
                r#"password="correct horse battery" rejected"#,
                r#"password="•••" rejected"#,
            ),
            (
                r#"body {\"password\":\"hunter two\"} sent"#,
                r#"body {\"password\":\"•••\"} sent"#,
            ),
            (r#"{"password"=>"hunter2"}"#, r#"{"password"=>"•••"}"#),
            (r#"password: 'it\'s long' ok"#, "password: '•••' ok"),
            (r#"password="cut off"#, r#"password="•••"#),
            ("DB_PASS=s3cretvalue", "DB_PASS=•••"),
            ("APIKey=9f8e7d6c5b4a;next=1", "APIKey=•••;next=1"),
            (
                "AccountKey=Zm9vYmFy;EndpointSuffix=core",
                "AccountKey=•••;EndpointSuffix=core",
            ),
            (
                "GET /f?X-Amz-Signature=0123456789abcdef0123&x=1",
                "GET /f?X-Amz-Signature=•••&x=1",
            ),
            (
                r#""credentials": {"user": "bob", "pin": "123456"} ok"#,
                r#""credentials": {•••} ok"#,
            ),
            ("sudo: password=/etc/x", "sudo: password=•••"),
            ("password=ab}cd;next", "password=•••;next"),
            (
                "\x1b[2mpassword\x1b[0m=\x1b[38;5;1mhunter2\x1b[0m ok",
                "password=••• ok",
            ),
            ("{user=bob, password=abc}", "{user=bob, password=•••}"),
            (
                "auth: {user: bob, password: abc}",
                "auth: {user: bob, password: •••}",
            ),
            (
                "passwordHash=$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
                "passwordHash=•••",
            ),
        ]);
    }

    #[test]
    fn every_cookie_and_sign_in_header_is_hidden() {
        check(&[
            (
                "Cookie: theme=dark; session=Abc123Xyz789Sess status=200",
                "Cookie: theme=•••; session=••• status=200",
            ),
            (
                "Set-Cookie: id=a3fWa; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; other=1",
                "Set-Cookie: id=•••; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; other=•••",
            ),
            (
                r#"{"cookie":"a=1; b=two","path":"/x"}"#,
                r#"{"cookie":"a=•••; b=•••","path":"/x"}"#,
            ),
            ("session_cookie=abc123 set", "session_cookie=••• set"),
            (
                "Authorization: Bearer abc123def456",
                "Authorization: Bearer •••",
            ),
            (
                "Authorization: Basic dXNlcjpwYXNz",
                "Authorization: Basic •••",
            ),
            ("x-api-key: 9f8e7d6c5b4a", "x-api-key: •••"),
            ("sent bearer QWxhZGRpbjpvcGVu", "sent bearer •••"),
            ("auth: Basic dXNlcjpwYXNzd29yZA==", "auth: Basic •••"),
            (
                "curl -s -u admin:s3cret https://x",
                "curl -s -u admin:••• https://x",
            ),
            ("sshpass -p 'two words' ssh web1", "sshpass -p ••• ssh web1"),
            (
                "docker login -u bob -p s3cretPass registry",
                "docker login -u bob -p ••• registry",
            ),
            ("redis-cli -a hunter2 ping", "redis-cli -a ••• ping"),
            ("mysql -u root -pSecret123 db", "mysql -u root -p••• db"),
            (
                "mysql --password hunter2 -h db",
                "mysql --password ••• -h db",
            ),
            (
                "cli --token 'ab cd' --verbose",
                "cli --token '•••' --verbose",
            ),
            (
                "<wsse:Password Type=\"t\">hunter2</wsse:Password>",
                "<wsse:Password Type=\"t\">•••</wsse:Password>",
            ),
        ]);
    }

    #[test]
    fn keys_and_tokens_are_hidden_without_a_name() {
        check(&[
            (
                "postgres://app:s3cr3t@db:5432/x",
                "postgres://app:•••@db:5432/x",
            ),
            ("redis://:pw@cache:6379", "redis://:•••@cache:6379"),
            ("key AKIAABCDEFGHIJKLMNOP used", "key ••• used"),
            (
                "shadow root:$6$saltsalt$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ:1",
                "shadow root:•••:1",
            ),
            ("got eyJhbGciOi.eyJzdWIiOi.sig_x here", "got ••• here"),
            (
                concat!(
                    "push with gh",
                    "p_16C7e42F292c6912E7710c838347Ae178B4a failed"
                ),
                "push with ••• failed",
            ),
            (
                concat!("stripe sk_", "live_4eC39HqLyjWZpTasdfgh declined"),
                "stripe ••• declined",
            ),
            (
                concat!("llm sk", "-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z failed"),
                "llm ••• failed",
            ),
            (
                concat!(
                    "post https://hooks.slack",
                    ".com/services/T01/B02/xyzXYZ123 500"
                ),
                "post https://hooks.slack.com/services/••• 500",
            ),
            (
                "loaded:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\ndone",
                "loaded:\n•••\ndone",
            ),
            (
                "MIIEowIBAAKCAQEA2b8Lc1GqzQ7fKwZ0m3n9YxR4tUvPqHs6dJeAo5BiCgNkMlF",
                "•••",
            ),
        ]);
    }

    #[test]
    fn ordinary_words_and_values_are_left_alone() {
        for line in [
            "Invalid token: expired",
            "tokens=5000 token_count=12 max_token=100",
            "password_reset=true for user 42",
            "password: <redacted>",
            r#"{"password"=>"[FILTERED]"}"#,
            r#"{"password":null,"token":""}"#,
            "password= user=bob",
            "secret: not found, password: required",
            "backbone_auth::middleware::AuthLayer::call_with_context",
            "backbone_auth::auth::{{closure}}::{{closure}} done",
            r#""hmac_secret":"********","api_key":"********""#,
            "mysql -u root -p -h db",
            "docker run -p 8080:80 nginx",
            "http://db:5432/path",
            "TTY=pts/0 ; PWD=/home/bob ; USER=root",
            "secretName: db-creds primary_key=42",
            "sig=11 auth=basic pass=true",
            "token: basic validation failed",
            "task-runner sk-learn-based-model-training-pipeline-for-tests",
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "/srv/App2/releases/2026/Build/Output/Libraries/Extensions/Plugins",
            "Authentication failed for user bob",
        ] {
            assert_eq!(masked(line), line);
        }
    }

    #[test]
    fn field_names_in_any_style_are_recognised() {
        for (name, value) in [
            ("password", "abc"),
            ("user.dbPassword", "abc"),
            ("AWSSecretAccessKey", "abc"),
            ("access_token", "abc123def"),
            ("Authorization", "Basic dXNlcjpwYXNz"),
            ("http.request.header.cookie", "a=1"),
        ] {
            assert!(field(name, value), "{name}={value}");
        }
        for (name, value) in [
            ("status", "500"),
            ("token_count", "123456"),
            ("password_reset", "true"),
            ("PWD", "/home/bob"),
            ("token", "expired"),
        ] {
            assert!(!field(name, value), "{name}={value}");
        }
    }
}
