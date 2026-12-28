use crate::{IpMode, Scan, numbers};
use localshield_core::{DetectorError, EntityType};
use std::net::IpAddr;

// Quoted local parts can contain spaces and escaped double quotes.
fn mailbox<'a>(before: &'a str, after: &str) -> &'a str {
    if let Some(head) = before.strip_suffix('"') {
        for (i, c) in head.char_indices().rev() {
            if matches!(c, '\n' | '\r') {
                break;
            }
            if c == '"'
                && head.as_bytes()[..i]
                    .iter()
                    .rev()
                    .take_while(|&&b| b == b'\\')
                    .count()
                    % 2
                    == 0
            {
                return &before[i..];
            }
        }
        return "";
    }
    let mut local = before
        .rsplit(|c: char| {
            !c.is_alphanumeric()
                && !matches!(c, '\u{300}'..='\u{36f}')
                && !".!#$%&*+-/?^_{|}~'=".contains(c)
        })
        .next()
        .unwrap_or_default();
    if let Some((head, tail)) = local.rsplit_once('/') {
        if head.starts_with('/') || head.is_empty() || after.starts_with('/') {
            local = tail;
        }
    }
    if after.starts_with('|') {
        local = local.rsplit('|').next().unwrap_or_default();
    }
    let mut from_query = false;
    if let Some((head, tail)) = local.rsplit_once(['?', '&']) {
        if tail.contains('=') && (head.is_empty() || head.contains('=') || after.starts_with('&')) {
            local = tail;
            from_query = true;
        }
    }
    if let Some((key, value)) = local.split_once('=') {
        let query_key = from_query
            && !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
        if query_key
            || value.starts_with('\'')
            || [
                "email",
                "e-mail",
                "mail",
                "user",
                "username",
                "login",
                "to",
                "from",
                "cc",
                "bcc",
                "recipient",
                "sender",
                "account",
                "contact",
                "owner",
                "author",
                "reply_to",
                "reply-to",
                "addr",
                "address",
            ]
            .iter()
            .any(|label| key.eq_ignore_ascii_case(label))
        {
            local = value;
        }
    }
    for mark in ["**", "__", "*", "_", "'", "~"] {
        if after.starts_with(mark) {
            if let Some(inner) = local.strip_prefix(mark) {
                return inner;
            }
        }
    }
    // Strip unified-diff line prefix (`+` / `-`) only at column 0 of a line.
    if local.len() > 1
        && local.starts_with(['+', '-'])
        && before
            .len()
            .checked_sub(local.len())
            .is_some_and(|pos| pos == 0 || before.as_bytes()[pos - 1] == b'\n')
    {
        return &local[1..];
    }
    local
}

// Distinguish SSH/Git remote connection targets (`ssh://git@host/repo`,
// `git@host:org/repo.git`, `ssh -p 2222 deploy@host`) from email addresses.
fn is_ssh_or_git_target(text: &str, start: usize, end: usize, local: &str) -> bool {
    let before = &text[..start];
    let after = &text[end..];
    // 1. Explicit `ssh://` or `git+ssh://` URI scheme directly before user@host.
    if before
        .as_bytes()
        .last_chunk::<6>()
        .is_some_and(|tail| tail.eq_ignore_ascii_case(b"ssh://"))
    {
        return true;
    }
    // 2. SCP-style Git/SSH target `user@host:path/to/repo.git` (colon followed by
    //    a non-whitespace path, not a port or prose colon).
    if let Some(rest) = after.strip_prefix(':') {
        let path = rest
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '}' | '>' | ',' | ';')
            })
            .next()
            .unwrap_or_default();
        if !path.is_empty()
            && !path.bytes().all(|b| b.is_ascii_digit())
            && (local.eq_ignore_ascii_case("git") || path.ends_with(".git") || path.contains('/'))
        {
            let line_before = before.rsplit('\n').next().unwrap_or(before);
            if local.eq_ignore_ascii_case("git")
                || path.ends_with(".git")
                || line_before
                    .split_whitespace()
                    .any(|w| matches!(w, "git" | "scp" | "rsync" | "sftp" | "ssh"))
            {
                return true;
            }
        }
    }
    // 3. Explicit `ssh` / `scp` / `sftp` / `rsync` command immediately preceding flags + target.
    let line_before = before.rsplit('\n').next().unwrap_or(before);
    let segment = line_before
        .rsplit([';', '|', '&'])
        .next()
        .unwrap_or(line_before)
        .trim_start()
        .trim_start_matches(['$', '#'])
        .trim_start();
    let mut tokens = segment.split_whitespace();
    let Some(cmd) = tokens.next() else {
        return false;
    };
    let tool = cmd.rsplit('/').next().unwrap_or(cmd);
    if !matches!(tool, "ssh" | "scp" | "sftp" | "rsync") {
        return false;
    }
    // Every intermediate token before `user@host` must be a CLI option or option value.
    let mut expect_opt_arg = false;
    for tok in tokens {
        if expect_opt_arg {
            expect_opt_arg = false;
            continue;
        }
        if tok.starts_with('-') {
            // Options like `-p`, `-i`, `-o`, `-l`, `-F`, `-J`, `-P` take a following argument.
            if matches!(
                tok,
                "-p" | "-P" | "-i" | "-o" | "-l" | "-F" | "-J" | "-c" | "-b" | "-e"
            ) {
                expect_opt_arg = true;
            }
            continue;
        }
        return false;
    }
    !expect_opt_arg
}

fn email(scan: &mut Scan<'_>, at: usize) -> Result<(), DetectorError> {
    if scan.template_host_separators.contains(&at) {
        return Ok(());
    }
    let domain = scan.text[at + 1..]
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '.' | '-' | '\u{300}'..='\u{36f}'))
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return Ok(());
    };
    let end = at + 1 + domain.len();
    let local = mailbox(&scan.text[..at], &scan.text[end..]);
    // Reject pure template placeholders like `${DB_PASSWORD}@host` or `{pass}@host`.
    let template_local = local
        .strip_prefix("${")
        .or_else(|| local.strip_prefix('{'))
        .and_then(|s| s.strip_suffix('}'))
        .is_some_and(|inner| {
            !inner.is_empty()
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        });
    if local.is_empty()
        || template_local
        || local == "\"\""
        || local.starts_with('.')
        || local.ends_with('.')
        || !local.starts_with('"') && local.contains("..")
        || tld.chars().count() < 2
        || !tld.chars().all(char::is_alphabetic)
        || domain
            .split('.')
            .any(|s| s.is_empty() || s.starts_with('-') || s.ends_with('-'))
    {
        return Ok(());
    }
    let start = at - local.len();
    if is_ssh_or_git_target(scan.text, start, end, local) {
        return Ok(());
    }
    let mut normalized = String::with_capacity(end - start);
    normalized.push_str(local);
    normalized.push('@');
    normalized.extend(domain.chars().flat_map(char::to_lowercase));
    scan.push(EntityType::Email, "contact.email", start, end, normalized)
}

fn excluded(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_documentation()
                || v.is_unspecified()
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || v.is_unique_local()
                || v.is_unicast_link_local()
                || v.segments()[..2] == [0x2001, 0xdb8]
        }
    }
}

mod paths;
pub(crate) use paths::{across_oid_arcs, typed_oid};

#[inline]
fn is_ip_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || matches!(b, b':' | b'.')
}

fn addresses(scan: &mut Scan<'_>, mode: IpMode) -> Result<(), DetectorError> {
    let bytes = scan.text.as_bytes();
    let mut last_end = 0usize;
    for pos in memchr::memchr2_iter(b'.', b':', bytes) {
        if pos < last_end {
            continue;
        }
        let mut start = pos;
        while start > 0 && is_ip_byte(bytes[start - 1]) {
            start -= 1;
        }
        // The first separator is at pos. Count separators while finding the end.
        let (mut dots, mut colons) = (0usize, 0usize);
        let mut end = pos;
        while let Some(&b) = bytes.get(end) {
            match b {
                b'.' => dots += 1,
                b':' => colons += 1,
                b if b.is_ascii_hexdigit() => {}
                _ => break,
            }
            end += 1;
        }
        last_end = end;
        if dots < 3 && colons < 2 {
            continue;
        }
        let token = &scan.text[start..end];
        let raw = token.trim_end_matches('.');
        // A port is outside the IPv4 span. Brackets already delimit IPv6.
        let candidate = if let Some(skip) = paths::compact_label(scan.text, start, raw) {
            (skip, &raw[skip..])
        } else if raw.contains('.') && !raw.contains("::") {
            let (before, after) = raw.split_once('.').unwrap_or_default();
            let prefix = before.rsplit(':').next().unwrap_or_default();
            let start = before.len() - prefix.len();
            let end = before.len() + 1 + after.find(':').unwrap_or(after.len());
            (start, &raw[start..end])
        } else {
            (0, raw)
        };
        let (skip, raw) = candidate;
        // Quick structural filter before `IpAddr::from_str`: IPv6 needs >= 2 colons,
        // IPv4 needs >= 7 bytes and exactly 3 dots.
        let rb = raw.as_bytes();
        let plausible_ip = if rb.len() < 2 {
            false
        } else if memchr::memchr(b':', rb).is_some() {
            rb.iter().filter(|&&b| b == b':').count() >= 2
        } else {
            rb.len() >= 7 && rb.iter().filter(|&&b| b == b'.').count() == 3
        };
        if !plausible_ip {
            continue;
        }
        let left = &scan.text[..start + skip];
        let right = &scan.text[start + skip + raw.len()..];
        if left.ends_with(char::is_alphanumeric) || right.starts_with(char::is_alphanumeric) {
            continue;
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            if (mode == IpMode::All || !excluded(ip)) && !paths::source_reference(left, raw, right)
            {
                scan.push(
                    EntityType::IpAddress,
                    "contact.ip",
                    start + skip,
                    start + skip + raw.len(),
                    ip.to_string(),
                )?;
            }
        }
    }
    Ok(())
}

fn dd_mm_yyyy(raw: &str) -> bool {
    let mut parts = raw.split('.');
    let (Some(d), Some(m), Some(y), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if d.len() != 2 || m.len() != 2 || y.len() != 4 {
        return false;
    }
    matches!(d.parse::<u8>(), Ok(1..=31))
        && matches!(m.parse::<u8>(), Ok(1..=12))
        && matches!(y.parse::<u16>(), Ok(1900..=2099))
}

fn phone(scan: &mut Scan<'_>, start: usize) -> Result<(), DetectorError> {
    let text = &scan.text[start..];
    let bytes = text.as_bytes();
    let international = bytes.first() == Some(&b'+') || bytes.starts_with(b"00");
    if international {
        let cc_off = if bytes[0] == b'+' { 1 } else { 2 };
        if !matches!(bytes.get(cc_off..cc_off + 2), Some(b"49" | b"43" | b"41")) {
            return Ok(());
        }
    } else if bytes.first() == Some(&b'0') {
        // Fast-reject standalone `0` or short numbers (< 8 digits) before `in_date_run`.
        let mut fast_digits = 0usize;
        let mut k = 0usize;
        while k < bytes.len() && fast_digits < 8 {
            let b = bytes[k];
            if b.is_ascii_digit() {
                fast_digits += 1;
                k += 1;
            } else if matches!(b, b' ' | b'\t' | b'/' | b'-' | b'(' | b')' | b'.') {
                k += 1;
            } else if b >= 0x80 {
                fast_digits = 8;
                break;
            } else {
                break;
            }
        }
        if fast_digits < 8 {
            return Ok(());
        }
    }
    if numbers::in_date_run(scan.text, start) {
        return Ok(());
    }
    let mut tail = text;
    if international {
        tail = &text[if text.starts_with('+') { 1 } else { 2 }..];
    } else if let Some(inner) = text.strip_prefix('(') {
        // Parenthesized national area code like `(030) 5550184`, never `call(0305550184)`.
        let area_digits = inner.bytes().take_while(u8::is_ascii_digit).count();
        let Some(after_paren) = inner.get(area_digits..).and_then(|s| s.strip_prefix(')')) else {
            return Ok(());
        };
        if !(2..=6).contains(&area_digits)
            || !after_paren
                .trim_start_matches([' ', '\t', '\u{a0}', '\u{202f}', '-', '/', '.'])
                .starts_with(|c: char| c.is_ascii_digit())
        {
            return Ok(());
        }
        tail = inner;
    }
    let mut count = 0;
    let mut extension = "";
    let mut end = 0;
    for (i, c) in tail.char_indices() {
        if c.is_ascii_digit() {
            let position = text.len() - tail.len() + i;
            if position > end {
                if numbers::date_run(scan.text, start + position) {
                    break;
                }
                if count >= if international { 9 } else { 8 } {
                    let gap = &text[end..position];
                    let next = &text[position..];
                    // An attached extension can look like a year. Validate
                    // the subscriber number independently if the extension
                    // would exceed its digit limit.
                    if gap == "-"
                        && next.bytes().take(5).take_while(u8::is_ascii_digit).count() == 4
                    {
                        if count + 4 > if international { 15 } else { 13 } {
                            extension = &text[end..position + 4];
                            break;
                        }
                    } else if numbers::column_break(&text[..end], gap, next) {
                        break;
                    }
                }
            }
            count += 1;
            if count > 16 {
                return Ok(());
            }
            end = text.len() - tail.len() + i + 1;
        } else if !((international || count >= 2)
            && c == '.'
            && tail.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit))
            && !matches!(
                c,
                ' ' | '\u{2009}' | '\t' | '\u{a0}' | '\u{202f}' | '/' | '-' | '(' | ')'
            )
        {
            break;
        }
    }
    if count < 8
        || numbers::radix_literal(scan.text, start, start + end)
        || crate::identifiers::in_iban_shaped_span(scan.text, start, start + end)
    {
        return Ok(());
    }
    let mut digits = if international {
        let national = tail[2..]
            .chars()
            .filter(char::is_ascii_digit)
            .take(count - 2);
        let trunk_zero = national.clone().next() == Some('0');
        if !(9..=15).contains(&(count - usize::from(trunk_zero))) {
            return Ok(());
        }
        let mut value = String::with_capacity(16);
        value.push('+');
        value.push_str(&tail[..2]);
        value.extend(national.skip(usize::from(trunk_zero)));
        value
    } else {
        if !(8..=13).contains(&count) {
            return Ok(());
        }
        let before = scan.text[..start].trim_end_matches([' ', ':', '.', '(']);
        // A byte-table ruler has all ten column indices, in order, and
        // repeated spaces between columns. Other comment numbers are data.
        let raw = &text[..end];
        if before.ends_with("//")
            && raw.contains("  ")
            && raw
                .split_ascii_whitespace()
                .eq(["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"])
        {
            return Ok(());
        }
        let context = ["tel", "telefon", "phone", "mobil", "fax"].iter().any(|s| {
            before
                .get(before.len().saturating_sub(s.len())..)
                .is_some_and(|v| v.eq_ignore_ascii_case(s))
        });
        if raw.contains('.') {
            if dd_mm_yyyy(raw) {
                return Ok(());
            }
            let two_part_phone = raw.split_once('.').is_some_and(|(a, b)| {
                a.len() >= 2 && b.len() >= 6 && b.bytes().all(|c| c.is_ascii_digit())
            });
            if !context && !two_part_phone {
                return Ok(());
            }
        }
        let ambiguous =
            text.starts_with("01") && !matches!(text.as_bytes()[2], b'5'..=b'7') && count == end;
        let continuation = before.ends_with(|c: char| c.is_ascii_digit())
            || before
                .strip_suffix(['-', '/'])
                .is_some_and(|s| s.trim_end().ends_with(|c: char| c.is_ascii_digit()));
        if !context && (ambiguous || continuation && !numbers::after_date_run(scan.text, start)) {
            return Ok(());
        }
        let mut value = String::with_capacity(count);
        value.extend(text[..end].chars().filter(char::is_ascii_digit));
        value
    };
    digits.push_str(extension);
    end += extension.len();
    scan.push(
        EntityType::Phone,
        "contact.dach_phone",
        start,
        start + end,
        digits,
    )
}

pub(super) fn scan(scan: &mut Scan<'_>, mode: IpMode) -> Result<(), DetectorError> {
    let bytes = scan.text.as_bytes();
    for i in memchr::memchr3_iter(b'@', b'+', b'0', bytes) {
        match bytes[i] {
            b'@' => email(scan, i)?,
            b'+' => {
                if (i == 0 || !bytes[i - 1].is_ascii_digit())
                    && bytes.get(i + 1) == Some(&b'4')
                    && matches!(bytes.get(i + 2), Some(b'1' | b'3' | b'9'))
                {
                    phone(scan, i)?;
                }
            }
            b'0' => {
                if i > 0
                    && bytes[i - 1] == b'('
                    && (i == 1 || !bytes[i - 2].is_ascii_alphanumeric())
                {
                    phone(scan, i - 1)?;
                }
                if i == 0 || !bytes[i - 1].is_ascii_digit() {
                    phone(scan, i)?;
                }
            }
            _ => {}
        }
    }
    if mode != IpMode::Disabled {
        addresses(scan, mode)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{IpMode, Stage1Detector};
    use localshield_core::{Detector, EntityType, Gate, ScanInput};

    #[test]
    fn address_runs_preserve_byte_offsets_and_boundaries() {
        let detector = Stage1Detector::default().with_ip_mode(IpMode::All);
        let fixture = "ä🙂192.0.2.1:8080 [::] [2001:db8::1] 192.0.2.3ä 🙂::ffff:192.0.2.2";
        let hits = detector
            .detect(&ScanInput::new(fixture, Gate::ToolResult))
            .unwrap();
        let ips: Vec<_> = hits
            .iter()
            .filter(|hit| hit.entity_type == EntityType::IpAddress)
            .map(|hit| hit.span.slice(fixture).unwrap())
            .collect();
        assert_eq!(ips, ["192.0.2.1", "::", "2001:db8::1", "::ffff:192.0.2.2"]);
    }
}
