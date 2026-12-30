use std::{borrow::Cow, sync::LazyLock};

use pulse_core::{Clock, DAY, HOUR, LevelSet, Line, MINUTE, Millis, SECOND, Severity, timestamp};
use regex::{Captures, Regex};

const HIDDEN: &str = "•••";
const ALREADY_SHOWN: [&str; 9] = [
    "time",
    "ts",
    "timestamp",
    "@timestamp",
    "level",
    "lvl",
    "severity",
    "msg",
    "message",
];

macro_rules! pattern {
    ($name:ident, $text:expr) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($text).expect("a built-in pattern is wrong"));
    };
}

pattern!(
    KEYED,
    r#"(?i)\b((?:[a-z0-9]+[_.\-])*(?:password|passwd|pwd|secret|token|api[_\-]?key|authorization|cookie|private[_\-]?key)["']?\s*[:=]\s*["']?)((?:(?:bearer|basic|token)\s+)?)([^\s"',;&}\]]+)"#
);
pattern!(
    SECRET_NAME,
    r"(?i)(?:^|[_.\-])(?:password|passwd|pwd|secret|token|api[_\-]?key|authorization|cookie|private[_\-]?key)$"
);
pattern!(BEARER, r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]{8,}");
pattern!(
    JWT,
    r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"
);
pattern!(AWS_KEY, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b");
pattern!(
    URL_PASSWORD,
    r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]*:)[^/\s@]+@"
);
pattern!(
    VARIABLE,
    r"(?x)
      (?P<uuid>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})
    | (?P<time>\d{4}-\d{2}-\d{2}(?:[T\ ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+\-]\d{2}:?\d{2})?)?
        |\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)
    | (?P<email>[\w.+\-]+@[\w\-]+\.[\w.\-]+)
    | (?P<ip>\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b)
    | (?P<hex>\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{8,}\b)
    | (?P<number>\d+(?:\.\d+)?)
    "
);

pub fn count(number: usize) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

pub fn clip(text: &str, most: usize) -> Cow<'_, str> {
    match text.char_indices().nth(most) {
        Some((at, _)) => Cow::Owned(format!("{}…", &text[..at])),
        None => Cow::Borrowed(text),
    }
}

pub fn at(clock: Clock, at: Millis) -> String {
    format!(
        "{}.{:03}",
        clock.date_time(at),
        (at + clock.offset).rem_euclid(SECOND)
    )
}

pub fn zone(clock: Clock) -> String {
    let minutes = clock.offset / MINUTE;
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.abs();
    format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

pub fn length(text: &str) -> Option<Millis> {
    let text = text.trim();
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit())?);
    let unit = match unit.trim() {
        "s" | "sec" | "secs" | "second" | "seconds" => SECOND,
        "m" | "min" | "mins" | "minute" | "minutes" => MINUTE,
        "h" | "hr" | "hrs" | "hour" | "hours" => HOUR,
        "d" | "day" | "days" => DAY,
        "w" | "week" | "weeks" => 7 * DAY,
        _ => return None,
    };
    number.parse::<Millis>().ok()?.checked_mul(unit)
}

pub fn moment(text: &str, clock: Clock, near: Millis, end: bool) -> Option<Millis> {
    let text = text.trim();
    if text.find(':').is_some_and(|colon| colon <= 2) {
        let day = clock.date_time(near);
        return moment(&format!("{} {text}", day.get(..10)?), clock, near, end);
    }
    if text.len() == 10 {
        let start = timestamp(&format!("{text} 00:00"))? - clock.offset;
        return Some(if end { start + DAY - 1 } else { start });
    }
    let found = timestamp(text)?;
    let time = text.get(11..)?;
    let zoned = time.ends_with(['Z', 'z']) || time.contains(['+', '-']);
    let found = if zoned { found } else { found - clock.offset };
    let clock_part = time.split(['Z', 'z', '+', '-']).next().unwrap_or_default();
    let spread = match (
        clock_part.matches(':').count(),
        clock_part.contains(['.', ',']),
    ) {
        (1, _) => MINUTE - 1,
        (_, false) => SECOND - 1,
        _ => 0,
    };
    Some(if end { found + spread } else { found })
}

pub fn level_label(levels: &LevelSet, severity: &Severity) -> String {
    match (levels.resolve(severity), severity) {
        (Some(level), _) => level.name.to_uppercase(),
        (None, Severity::Name(name)) => name.to_uppercase(),
        (None, Severity::Number(number)) => number.to_string(),
    }
}

fn secret(key: &str, value: &str) -> bool {
    let value_lower = value.to_ascii_lowercase();
    let empty = [
        "null",
        "none",
        "nil",
        "true",
        "false",
        "undefined",
        "redacted",
    ];
    if empty.contains(&value_lower.trim_matches(['<', '>', '[', ']']))
        || value.chars().all(|c| matches!(c, '*' | '•' | 'x' | 'X'))
    {
        return false;
    }
    let key = key.to_ascii_lowercase();
    let always = ["password", "passwd", "pwd", "secret", "cookie", "private"];
    always.iter().any(|word| key.contains(word))
        || value.len() >= 20
        || (value.len() >= 6 && value.bytes().any(|b| b.is_ascii_digit()))
}

pub fn masked(text: &str) -> String {
    let text = KEYED.replace_all(text, |found: &Captures| {
        if secret(&found[1], &found[3]) {
            format!("{}{}{HIDDEN}", &found[1], &found[2])
        } else {
            found[0].to_string()
        }
    });
    let text = BEARER.replace_all(&text, "${1}•••");
    let text = JWT.replace_all(&text, HIDDEN);
    let text = AWS_KEY.replace_all(&text, HIDDEN);
    URL_PASSWORD.replace_all(&text, "${1}•••@").into_owned()
}

pub struct Style<'a> {
    pub clock: Clock,
    pub levels: &'a LevelSet,
    pub hide_secrets: bool,
}

impl Style<'_> {
    pub fn text(&self, text: &str) -> String {
        if self.hide_secrets {
            masked(text)
        } else {
            text.into()
        }
    }

    pub fn value(&self, name: &str, value: &str) -> String {
        if self.hide_secrets && SECRET_NAME.is_match(name) && secret(name, value) {
            return HIDDEN.into();
        }
        let value = self.text(value);
        if value.is_empty() || value.contains([' ', '"', '\n', '\t']) {
            format!("{value:?}")
        } else {
            value
        }
    }

    pub fn line(&self, line: &Line, source: Option<&str>, rows: usize, most: usize) -> String {
        let mut out = at(self.clock, line.id.at);
        if let Some(severity) = &line.severity {
            out.push(' ');
            out.push_str(&level_label(self.levels, severity));
        }
        if let Some(source) = source {
            out.push_str(&format!(" [{source}]"));
        }
        let message = self.text(line.message.trim_end());
        let mut message = message.lines();
        if let Some(first) = message.next() {
            out.push(' ');
            out.push_str(first.trim_end());
        }
        for (name, value) in &line.fields {
            if !ALREADY_SHOWN.contains(&name.as_ref()) {
                out.push_str(&format!(" {name}={}", self.value(name, value)));
            }
        }
        for row in message.by_ref().take(rows.saturating_sub(1)) {
            out.push_str("\n    ");
            out.push_str(row.trim_end());
        }
        let more = message.count();
        if more > 0 {
            out.push_str(&format!(
                "\n    … {more} more lines, read_around shows them"
            ));
        }
        clip(&out, most).into_owned()
    }
}

fn general(text: &str) -> String {
    let replaced = VARIABLE.replace_all(text, |found: &Captures| {
        let whole = &found[0];
        let start = found.get(0).map_or(0, |found| found.start());
        let after_letter = text[..start].ends_with(|c: char| c.is_ascii_alphabetic());
        let digits = whole.bytes().all(|b| b.is_ascii_digit());
        let put = if found.name("uuid").is_some() {
            "<uuid>"
        } else if found.name("time").is_some() {
            "<time>"
        } else if found.name("email").is_some() {
            "<email>"
        } else if found.name("ip").is_some() {
            "<ip>"
        } else if found.name("hex").is_some() && !digits {
            if whole.bytes().any(|b| b.is_ascii_digit()) {
                "<hex>"
            } else {
                whole
            }
        } else if after_letter {
            whole
        } else {
            "<n>"
        };
        put.to_string()
    });
    replaced.into_owned()
}

pub fn template(message: &str) -> String {
    let mut rows = message.trim().lines().map(str::trim);
    let mut out = general(rows.next().unwrap_or_default());
    if let Some(cause) = rows.rfind(|row| names_a_failure(row)) {
        out.push_str(" … ");
        out.push_str(&general(cause));
    }
    clip(&out, 200).into_owned()
}

pub fn names_a_failure(row: &str) -> bool {
    let row = row.trim();
    row.strip_prefix("Caused by: ")
        .unwrap_or(row)
        .split([':', ' '])
        .next()
        .is_some_and(|word| word.ends_with("Error") || word.ends_with("Exception"))
}

pub fn plural(number: usize, one: &str) -> String {
    let many = match one.strip_suffix('y') {
        Some(stem) => format!("{stem}ies"),
        None if one.ends_with("ch") => format!("{one}es"),
        None => format!("{one}s"),
    };
    format!(
        "{} {}",
        count(number),
        if number == 1 { one } else { &many }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_get_commas() {
        for (number, said) in [
            (0, "0"),
            (999, "999"),
            (1_000, "1,000"),
            (12_345_678, "12,345,678"),
        ] {
            assert_eq!(count(number), said);
        }
    }

    #[test]
    fn times_are_read_in_the_local_zone() {
        let india = Clock::minutes(330);
        let near = 1_797_948_545_000;
        let at_nine = timestamp("2026-12-22T09:00:00+05:30").unwrap();
        assert_eq!(
            moment("2026-12-22 09:00", india, near, false),
            Some(at_nine)
        );
        assert_eq!(
            moment("2026-12-22 09:00", india, near, true),
            Some(at_nine + MINUTE - 1)
        );
        assert_eq!(moment("09:00:00", india, near, false), Some(at_nine));
        assert_eq!(moment("09:00", india, near, false), Some(at_nine));
        assert_eq!(
            moment("2026-12-22T03:30:00Z", india, near, false),
            Some(at_nine)
        );
        assert_eq!(
            moment("2026-12-22T09:00:00.500+05:30", india, near, true),
            Some(at_nine + 500)
        );
        assert_eq!(
            moment("2026-12-22", india, near, false),
            Some(at_nine - 9 * HOUR)
        );
        assert_eq!(
            moment("2026-12-22", india, near, true),
            Some(at_nine + 15 * HOUR - 1)
        );
        assert_eq!(moment("yesterday", india, near, false), None);
        assert_eq!(length("15m"), Some(15 * MINUTE));
        assert_eq!(length("2 days"), Some(2 * DAY));
        assert_eq!(length("m"), None);
        assert_eq!(length("10"), None);
        assert_eq!(at(india, at_nine + 7), "2026-12-22 09:00:00.007");
        assert_eq!(zone(india), "UTC+05:30");
        assert_eq!(zone(Clock::minutes(-90)), "UTC-01:30");
    }

    #[test]
    fn secrets_are_hidden_and_ordinary_words_are_not() {
        for (line, said) in [
            ("login password=hunter2 ok", "login password=••• ok"),
            (r#"{"client_secret":"abc"}"#, r#"{"client_secret":"•••"}"#),
            (
                "Authorization: Bearer abc123def456",
                "Authorization: Bearer •••",
            ),
            ("x-api-key: 9f8e7d6c5b4a", "x-api-key: •••"),
            ("sent bearer QWxhZGRpbjpvcGVu", "sent bearer •••"),
            (
                "postgres://app:s3cr3t@db:5432/x",
                "postgres://app:•••@db:5432/x",
            ),
            ("key AKIAABCDEFGHIJKLMNOP used", "key ••• used"),
            ("got eyJhbGciOi.eyJzdWIiOi.sig_x here", "got ••• here"),
        ] {
            assert_eq!(masked(line), said);
        }
        for line in [
            "Invalid token: expired",
            "tokens=5000 token_count=12",
            "password_reset=true for user 42",
            "password: <redacted>",
            "http://db:5432/path",
        ] {
            assert_eq!(masked(line), line);
        }
    }

    #[test]
    fn messages_that_differ_only_in_values_group_together() {
        assert_eq!(
            template("timeout after 5000ms for user 42 from 10.0.0.7:5123"),
            "timeout after <n>ms for user <n> from <ip>"
        );
        assert_eq!(
            template(
                "order 9f1c2a7e-0000-4b1a-9d2f-6a1b2c3d4e5f on s3 failed at 2026-12-22 09:00:01"
            ),
            "order <uuid> on s3 failed at <time>"
        );
        assert_eq!(
            template("commit deadbeef4 by a@b.co; code 0x1F; id 123456789; faced"),
            "commit <hex> by <email>; code <hex>; id <n>; faced"
        );
        assert_eq!(
            template("job 7 died\nTraceback (most recent call last):\n  File x\nKeyError: 'id9'\n"),
            "job <n> died … KeyError: 'id9'"
        );
        assert_eq!(
            template("request failed\njava.lang.IllegalStateException: closed\n\tat a.B(B.java:7)"),
            "request failed … java.lang.IllegalStateException: closed"
        );
        assert_eq!(plural(1, "line"), "1 line");
        assert_eq!(plural(2_000, "entry"), "2,000 entries");
        assert_eq!(plural(0, "match"), "0 matches");
    }
}
