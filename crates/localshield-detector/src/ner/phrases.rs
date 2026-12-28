//! Developer terminology and common date and label formats.

/// Default developer & tech-ecosystem allowlist (lowercase) for Stage 2 NER.
pub(super) const BUILTIN_TECH_ALLOWLIST: &[&str] = &[
    "amazon web services",
    "angular",
    "anthropic",
    "antigravity",
    "apache",
    "apache kafka",
    "apple",
    "apple silicon",
    "arch linux",
    "aws",
    "axum",
    "azure",
    "babelscape",
    "bsig",
    "cargo",
    "claude",
    "claude code",
    "cloudflare",
    "codex",
    "command line",
    "command line interface",
    "cursor",
    "debian",
    "deepmind",
    "distilbert",
    "docker",
    "domain socket",
    "dsgvo",
    "elster",
    "fedora",
    "firebase",
    "futures",
    "gdpr",
    "gemini",
    "github",
    "github actions",
    "gitlab",
    "gliner",
    "golang",
    "google antigravity",
    "google cloud",
    "grafana",
    "graphql",
    "grpc",
    "huggingface",
    "hyper",
    "iban",
    "intel",
    "intel core",
    "javascript",
    "json",
    "jwt",
    "kafka",
    "kubernetes",
    "langchain",
    "langdock",
    "linux",
    "llama",
    "localshield",
    "logicc",
    "macos",
    "microsoft",
    "microsoft presidio",
    "minilm",
    "mistral",
    "mit",
    "mit license",
    "apache license",
    "open source",
    "mongodb",
    "mozilla",
    "mwst",
    "mysql",
    "next.js",
    "nginx",
    "nodejs",
    "node.js",
    "onnx",
    "onnx runtime",
    "openai",
    "openai codex",
    "opencode",
    "openssh",
    "openssl",
    "postgres",
    "postgresql",
    "presidio",
    "privaite",
    "prometheus",
    "python",
    "pytorch",
    "react",
    "react native",
    "redis",
    "release notes",
    "reqwest",
    "rust",
    "rustdoc",
    "rustfmt",
    "rustls",
    "see other",
    "sepa",
    "serde",
    "serde_json",
    "slack",
    "sqlite",
    "stripe",
    "supabase",
    "svelte",
    "systemd",
    "tailwind",
    "tailwind css",
    "tauri",
    "tauri v2",
    "tensorflow",
    "terraform",
    "textwash",
    "textwash pro",
    "thiserror",
    "tokio",
    "toml",
    "tower",
    "tracing",
    "typescript",
    "ubuntu",
    "unix domain socket",
    "user agent",
    "user profile",
    "vercel",
    "visual studio code",
    "vite",
    "vue",
    "wavect",
    "webpack",
    "windows",
    "windows named pipe",
    "yaml",
    "zeroize",
    // Common greetings, user interface labels and developer documentation.
    "hallo welt",
    "hello world",
    "good morning",
    "the mit",
    "the mit license",
    "the apache license",
    "the rust team",
    "domain names",
    "domain name system",
    "syntax highlighting",
    "software development",
    "language server",
    "dns server",
    "state machine",
    "version control",
    "source code",
    "local storage",
    "developer tools",
    "unit tests",
    "test suite",
    "test case",
    "json web token",
    "api key",
    "http request",
    "error handling",
    "system prompt",
    "tool result",
    "string literal",
    "configuration file",
    "connection reset",
    "datagram sockets",
    "stream sockets",
    "domain sockets",
    "unix sockets",
    "socket address",
    "socket options",
    "socket types",
    "network protocol",
    "base rules",
    "branch nodes",
    "leaf nodes",
    "parent nodes",
    "child nodes",
    "serial bus",
    "universal serial bus",
    "binary search",
    "linear search",
    "hash map",
    "hash table",
    "linked list",
    "binary tree",
    "tree nodes",
    "priority queue",
    "command line arguments",
    "key value",
    "key pair",
    "audit summary",
    "oh noes",
    "benutzer name",
    "neue datei",
    "meine anwendung",
    "erste schritte",
    // HTTP reason phrases.
    "bad request",
    "internal server error",
    "not found",
    "service unavailable",
    "unauthorized access",
    "method not allowed",
    "forbidden access",
    "no content",
    "temporary redirect",
    "permanent redirect",
    "request timeout",
];

pub(super) fn is_closing_signoff(line: &str) -> bool {
    let trimmed = line.trim().trim_end_matches([',', '!', '.']);
    if trimmed.len() < 7 || trimmed.len() > 48 {
        return false;
    }
    // Fast-reject by first byte (ASCII case-insensitive) before lowering.
    let first = trimmed.as_bytes()[0].to_ascii_lowercase();
    if !matches!(
        first,
        b'v' | b'm' | b'f' | b'b' | b'l' | b'h' | b's' | b'k' | b'w' | b'y' | b'r'
    ) {
        return false;
    }
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    for ch in trimmed.chars() {
        for lc in ch.to_lowercase() {
            let mut tmp = [0u8; 4];
            let encoded = lc.encode_utf8(&mut tmp).as_bytes();
            if len + encoded.len() > buf.len() {
                return false;
            }
            buf[len..len + encoded.len()].copy_from_slice(encoded);
            len += encoded.len();
        }
    }
    let Ok(lower) = std::str::from_utf8(&buf[..len]) else {
        return false;
    };
    matches!(
        lower,
        "viele grüße"
            | "viele gruesse"
            | "mit freundlichen grüßen"
            | "mit freundlichen gruessen"
            | "freundliche grüße"
            | "freundliche gruesse"
            | "beste grüße"
            | "beste gruesse"
            | "liebe grüße"
            | "liebe gruesse"
            | "herzliche grüße"
            | "herzliche gruesse"
            | "schöne grüße"
            | "schoene gruesse"
            | "best regards"
            | "kind regards"
            | "warm regards"
            | "yours sincerely"
            | "yours faithfully"
            | "sincerely"
            | "regards"
            | "vielen dank"
            | "besten dank"
            | "herzlichen dank"
    )
}

pub(super) fn is_signoff_or_greeting(lower: &str) -> bool {
    is_closing_signoff(lower)
        || matches!(
            lower.trim_end_matches([',', '!', '.']),
            "guten tag"
                | "guten morgen"
                | "guten abend"
                | "sehr geehrte"
                | "sehr geehrter"
                | "hallo welt"
                | "hello world"
                | "good morning"
                | "good afternoon"
                | "good evening"
        )
}

// A model can select only part of a larger term. Do not allowlist the
// fragment itself: the same words can be a valid name in another field.
pub(super) fn technical_fragment(before: &str, words: &[&str], after: &str) -> bool {
    let followed_by = |s: &str| {
        after
            .strip_prefix(s)
            .is_some_and(|tail| !tail.starts_with(char::is_alphanumeric))
    };
    match words {
        ["Max" | "Maximum" | "Min" | "Minimum", "Ack"] => followed_by(" Delay"),
        ["A" | "An", "Adler"] => followed_by("-32"),
        ["Chain", "Head"] => [" (SHA-256)", " (SHA-384)", " (SHA-512)"]
            .iter()
            .any(|s| after.starts_with(s)),
        ["World", letter] => letter.len() == 1 && before.ends_with("Hello "),
        [count, label] if after.starts_with(':') => {
            count
                .strip_suffix(',')
                .is_some_and(|s| s.parse::<u32>().is_ok())
                && label.chars().all(char::is_alphabetic)
        }
        ["Journal," | "Proceedings,", volume, page] => {
            volume
                .strip_suffix(',')
                .is_some_and(|v| v.parse::<u16>().is_ok())
                && page.parse::<u16>().is_ok()
                && after
                    .strip_prefix('-')
                    .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
        }
        _ => false,
    }
}

/// Require both halves of a technical label. A surname such as Handler
/// by itself does not disqualify a name or a company with a legal form.
pub(super) fn technical_label(words: &[&str], lower: &str) -> bool {
    // An acronym can be a single model token or part of a longer heading.
    // Keep these checks case-sensitive: e.g. "Io" can be a name, "IO" in
    // "File IO" denotes input/output. Never discard a longer company name.
    if matches!(
        words,
        [_, "URL" | "URI"]
            | ["Public" | "Private" | "REST", "API"]
            | ["HTTP" | "HTTPS", "Status", "Code"]
            | [
                "HTTP" | "HTTPS",
                "Method" | "Version" | "Headers" | "Status"
            ]
            | ["API", "Endpoint" | "Reference"]
            | [
                "Request"
                    | "Client"
                    | "User"
                    | "Service"
                    | "Connection"
                    | "Session"
                    | "Trace"
                    | "Event"
                    | "Span",
                "ID"
            ]
            | ["DNS", "Lookup"]
            | ["File", "IO"]
            | ["UTF", "Encoding"]
            | ["OAuth", "Token"]
            | ["Within", "A"]
            | ["Within", "A", "Register"]
    ) {
        return true;
    }
    if let [left, right] = words {
        if matches!(
            *left,
            "String"
                | "Rendering"
                | "Buffering"
                | "Clustering"
                | "Measuring"
                | "Filtering"
                | "Ordering"
        ) && right.parse::<u32>().is_ok()
        {
            return true;
        }
        if matches!(
            *left,
            "Thread" | "Appendix" | "Table" | "Section" | "Figure"
        ) && right.len() == 1
            && right.starts_with(|c: char| c.is_ascii_uppercase())
        {
            return true;
        }
        if technical_pair(lower) {
            return true;
        }
        if left.bytes().all(|b| b.is_ascii_digit())
            && matches!(
                *right,
                "KiB"
                    | "MiB"
                    | "GiB"
                    | "TiB"
                    | "KB"
                    | "MB"
                    | "GB"
                    | "TB"
                    | "Bytes"
                    | "Milliseconds"
                    | "Seconds"
                    | "Minutes"
                    | "Hours"
            )
        {
            return true;
        }
    }

    // The model can select any contiguous sub-span of an HTTP date.
    let date = match words {
        [
            "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat," | "Sun,",
            rest @ ..,
        ] => rest,
        _ => words,
    };
    let month = |m: &str| {
        matches!(
            m,
            "Jan"
                | "Feb"
                | "Mar"
                | "Apr"
                | "May"
                | "Jun"
                | "Jul"
                | "Aug"
                | "Sep"
                | "Oct"
                | "Nov"
                | "Dec"
                | "January"
                | "February"
                | "March"
                | "April"
                | "June"
                | "July"
                | "August"
                | "September"
                | "October"
                | "November"
                | "December"
        )
    };
    let day = |s: &str| s.len() <= 2 && matches!(s.parse::<u8>(), Ok(1..=31));
    let year = |s: &str| s.len() == 4 && s.bytes().all(|c| c.is_ascii_digit());
    match date {
        [d] => date.len() < words.len() && day(d),
        [a, b] => day(a) && month(b) || month(a) && year(b),
        [a, b, y] => {
            year(y) && (day(a) && month(b) || month(a) && b.strip_suffix(',').is_some_and(day))
        }
        _ => false,
    }
}

// Both words must fit. A surname such as Handler or Server is plausible
// when preceded by an actual first name. Legal forms use a separate path.
fn technical_pair(lower: &str) -> bool {
    let Some((head, tail)) = lower.split_once(' ') else {
        return false;
    };
    const HEADS: &[&str] = &[
        "string",
        "file",
        "system",
        "buffer",
        "network",
        "access",
        "local",
        "request",
        "response",
        "memory",
        "service",
        "default",
        "client",
        "server",
        "error",
        "input",
        "output",
        "timeout",
        "process",
        "current",
        "database",
        "record",
        "session",
        "token",
        "event",
        "user",
        "proxy",
        "status",
        "content",
        "first",
        "last",
        "data",
        "connection",
        "window",
        "domain",
        "project",
        "primary",
        "foreign",
        "public",
        "private",
        "secret",
        "account",
        "general",
        "build",
        "header",
        "tool",
        "cli",
        "dependency",
    ];
    const TAILS: &[&str] = &[
        "name",
        "value",
        "handler",
        "length",
        "size",
        "code",
        "message",
        "configuration",
        "type",
        "options",
        "status",
        "index",
        "version",
        "limit",
        "format",
        "cache",
        "error",
        "path",
        "address",
        "body",
        "system",
        "systems",
        "settings",
        "preferences",
        "manager",
        "server",
        "key",
        "secret",
        "token",
        "source",
        "provider",
        "interface",
        "information",
        "output",
        "input",
        "header",
        "profile",
        "graph",
    ];
    HEADS.contains(&head) && TAILS.contains(&tail)
        || matches!(head, "my" | "new" | "example" | "demo" | "test")
            && matches!(tail, "app" | "project" | "application")
}
