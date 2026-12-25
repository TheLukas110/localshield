//! Recognize complete, purely symbolic accessors. Arguments containing real
//! fallback values, concatenation and unknown methods fall through to the
//! literal scanner. This never waives the independent provider or PII scans.
use super::syntax::ident;

fn reference(expr: &str) -> bool {
    expr.split('.').all(ident)
}

fn symbolic_default(s: &str) -> bool {
    matches!(s, "''" | "\"\"") || reference(s)
}

fn header(label: &str) -> bool {
    [
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
    ]
    .iter()
    .any(|key| label.eq_ignore_ascii_case(key))
}

fn selector(label: &str) -> bool {
    ident(label) && super::is_credential_key(label)
}

// Require a prompt, not just a call to a function named "input".
fn prompt(label: &str) -> bool {
    let Some(text) = label.trim_end().strip_suffix(':') else {
        return false;
    };
    let text = text.strip_prefix("Enter ").unwrap_or(text);
    let text = text.strip_prefix("your ").unwrap_or(text);
    ["password", "token", "passphrase", "api key", "secret"]
        .iter()
        .any(|name| text.eq_ignore_ascii_case(name))
}

// Return precisely the unconsumed suffix of a lookup. The argument must
// have the grammar of a key, not an arbitrary (possibly escaped) string.
fn accessor(expr: &str) -> Option<&str> {
    if let Some(name) = expr
        .strip_prefix("process.env.")
        .or_else(|| expr.strip_prefix("import.meta.env."))
        .or_else(|| expr.strip_prefix("var."))
    {
        let tail = name.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        return ident(&name[..name.len() - tail.len()]).then_some(tail);
    }

    let headers = expr
        .strip_prefix("request.headers().")
        .or_else(|| expr.strip_prefix("req.headers()."));
    let expr = headers.unwrap_or(expr);
    let (call, rest) = expr.split_once(['(', '['])?;
    let call = match (headers.is_some(), call) {
        (true, "get" | "contains_key") => "headers.get",
        (true, _) => return None,
        (false, _) => call,
    };
    let bracket = expr.as_bytes()[expr.len() - rest.len() - 1] == b'[';
    let rest = rest.trim_start();
    let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let (label, rest) = rest[1..].split_once(quote)?;
    let valid = match call {
        "os.environ" | "process.env" | "ENV" | "$_ENV" | "$_SERVER" if bracket => ident(label),
        "request.headers" | "req.headers" | "headers" if bracket => header(label),
        "data" | "config" | "settings" | "request.body" | "response.data" | "req.body"
            if bracket =>
        {
            selector(label)
        }
        _ if bracket => false,
        "os.getenv" | "os.Getenv" | "getenv" | "std::env::var" | "env::var"
        | "std::env::var_os" | "env::var_os" | "env!" | "option_env!" | "System.getenv"
        | "os.environ.get" | "ENV.fetch" | "Deno.env.get" | "sys.env" | "sys.env.get" => {
            ident(label)
        }
        "System.getProperty" | "properties.getProperty" => reference(label),
        "request.headers.get"
        | "request.Header.Get"
        | "headers.get"
        | "header.get"
        | "req.headers.get"
        | "req.get"
        | "req.header"
        | "request.getHeader" => header(label),
        "config.GetValue<string>"
        | "configuration.GetValue<string>"
        | "settings.GetValue<string>" => {
            label.split([':', '.']).all(ident) && super::is_credential_key(label)
        }
        "localStorage.getItem"
        | "sessionStorage.getItem"
        | "storage.read"
        | "request.POST.get"
        | "request.GET.get"
        | "request.args.get"
        | "request.form.get"
        | "config.get"
        | "settings.get"
        | "cookies.get"
        | "request.cookies.get"
        | "secretManager.getSecret"
        | "read_secret_from_env"
        | "cli.get_one::<String>" => selector(label),
        "getpass"
        | "getpass.getpass"
        | "input"
        | "prompt"
        | "window.prompt"
        | "read_password"
        | "stdin.read_password"
        | "prompt_password" => prompt(label),
        "document.querySelector" | "document.getElementById" => {
            (selector(label)
                || call == "document.querySelector"
                    && (label == "input" || label.strip_prefix('#').is_some_and(selector)))
                && rest.starts_with(").value")
        }
        _ => false,
    };
    if !valid {
        return None;
    }
    let rest = rest.trim_start();
    if let Some(arg) = rest.strip_prefix(',') {
        if !matches!(
            call,
            "os.getenv"
                | "os.environ.get"
                | "ENV.fetch"
                | "System.getProperty"
                | "properties.getProperty"
                | "config.get"
                | "settings.get"
                | "request.args.get"
                | "request.form.get"
        ) {
            return None;
        }
        let (default, rest) = arg.split_once(')')?;
        let default = default.trim();
        let default = default.strip_prefix("default=").unwrap_or(default).trim();
        return symbolic_default(default).then_some(rest);
    }
    let tail = rest.strip_prefix(if bracket { ']' } else { ')' })?;
    if matches!(
        call,
        "request.cookies.get" | "document.querySelector" | "document.getElementById"
    ) {
        return Some(
            tail.strip_prefix("?.value")
                .or_else(|| tail.strip_prefix(".value"))
                .unwrap_or(tail),
        );
    }
    Some(tail)
}

fn suffix(mut rest: &str) -> bool {
    loop {
        let Some(next) = super::syntax::after_comments(rest.trim_start()) else {
            return false;
        };
        rest = next;
        if matches!(rest, "" | "?" | "!") {
            return true;
        }
        if let Some(fallback) = rest
            .strip_prefix("??")
            .or_else(|| rest.strip_prefix("||"))
            .or_else(|| rest.strip_prefix("or "))
        {
            let fallback = fallback.trim();
            return symbolic_default(fallback)
                || fallback
                    .strip_prefix("sys.exit(")
                    .and_then(|s| s.strip_suffix(')'))
                    .is_some_and(|arg| {
                        let Some(q) = arg.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
                            return false;
                        };
                        arg[1..]
                            .strip_suffix(q)
                            .and_then(|s| s.strip_prefix("Missing "))
                            .is_some_and(|name| name == "API key" || selector(name))
                    });
        }
        let Some(method) = rest.strip_prefix("?.").or_else(|| rest.strip_prefix('.')) else {
            return false;
        };
        let Some((name, args)) = method.split_once('(') else {
            return false;
        };
        let Some((first, tail)) = args.split_once(')') else {
            return false;
        };
        let arg = first.trim();
        let valid = match name {
            "unwrap" | "ok" | "unwrap_or_default" | "as_deref" | "trim" | "strip" | "to_owned"
            | "to_string" | "clone" => arg.is_empty(),
            "unwrap_or" => symbolic_default(arg),
            "map_err" | "map" => arg.split("::").all(ident),
            "unwrap_or_else" | "filter" => {
                let Some((var, body)) = arg.strip_prefix('|').and_then(|s| s.split_once('|'))
                else {
                    return false;
                };
                let body = body.trim_start();
                let valid = match name {
                    "filter" => {
                        ident(var)
                            && body.strip_prefix('!').and_then(|s| s.strip_prefix(var))
                                == Some(".is_empty(")
                    }
                    _ => {
                        (var.is_empty() || ident(var))
                            && body
                                .strip_suffix('(')
                                .is_some_and(|path| path.split("::").all(reference))
                    }
                };
                if !valid || !tail.starts_with(')') {
                    return false;
                }
                rest = &tail[1..];
                continue;
            }
            _ => false,
        };
        if !valid {
            return false;
        }
        rest = tail;
    }
}

pub(super) fn read(expr: &str) -> bool {
    if let Some(inner) = expr
        .strip_prefix("${{")
        .and_then(|v| v.strip_suffix("}}"))
        .map(str::trim)
    {
        if inner == "github.token" {
            return true;
        }
        if let Some(name) = inner
            .strip_prefix("secrets.")
            .or_else(|| inner.strip_prefix("vars."))
            .or_else(|| inner.strip_prefix("inputs."))
            .or_else(|| inner.strip_prefix("env."))
        {
            return ident(name);
        }
    }
    let expr = expr.strip_prefix("await ").unwrap_or(expr);
    let expr = expr
        .strip_prefix("strings.TrimSpace(")
        .and_then(|inner| inner.strip_suffix(')'))
        .unwrap_or(expr);
    accessor(expr).is_some_and(suffix)
}

// A block returning the result of a single lookup, with no fallback.
// The same variable must be returned without any added literal.
pub(super) fn block(expr: &str) -> bool {
    let Some(body) = expr.strip_prefix('{').and_then(|b| b.strip_suffix('}')) else {
        return false;
    };
    let Some((name, rest)) = body
        .trim()
        .strip_prefix("let ")
        .and_then(|b| b.split_once('='))
    else {
        return false;
    };
    let Some((call, result)) = rest.split_once(';') else {
        return false;
    };
    ident(name.trim_end()) && result.trim() == name.trim_end() && read(call.trim())
}
