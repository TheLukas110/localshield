//! Synthetic source paths, RFC section labels and look-alike address data.
use super::*;

#[test]
fn rust_module_paths_constants_and_turbofish_do_not_mask_ipv6_data() {
    let mut m = Matrix::new();
    for mode in [IpMode::Public, IpMode::All] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, snippet) in [
            "/// * A `dfa::DFA` is returned.",
            "/// See [`dfa::DFA`](crate::dfa::DFA).",
            "/// nfa::other::NFA, nfa::kind::NFA or dfa::DFA.",
            "///     dfa::DFA,",
            "use crate::{self, dfa::DFA};",
            "/// use local::{dfa::DFA, api::Client};",
            "    dfa::DFA,",
            "writeln!(f, \"dfa::DFA(\")?;",
            "if state == DFA::DEAD {",
            "state == DFA::DEAD",
            "if current != DFA::DEAD {",
            "self.dead = DFA::DEAD;",
            "table[slot] = DFA::DEAD;",
            "data[id.to_index() + pos] = DFA::DEAD;",
            "let mut start = DFA::DEAD;",
            "let mut table = vec![DFA::DEAD; state_count];",
            "states: vec![DFA::DEAD; len],",
            "assert_eq!(state, DFA::DEAD);",
            "vec![E::A, E::B]",
            "match value { E::A => 1, E::B => 2 }",
            "/// * `E::A` and `E::B` are enum variants.",
            "///     E::A => consume(),",
            "let value = enum_a::B;",
            "let _ = encode_ab::<0>(self.0);",
            "let value = load_b::<{ Self::MASK.0 as i8 as i32 }>(x);",
            "use core::arch::x86_64::__m256i;",
            "use core::arch::x86_64::__m128i;",
            "use std::arch::x86_64::*;",
            "use crate::abc::{self, DEF};",
            "/// // use a::<b>::c;",
            "let value = Vec::<u8>::new();",
            "/// let input = r#\" a::b </> c::d::e \"#;",
            "let mut x = Default::default();",
            "let v = thing_b::<42>::default();",
        ]
        .into_iter()
        .enumerate()
        {
            for (j, hint) in HINTS.into_iter().enumerate() {
                m.check(
                    &format!("rust-path/{mode:?}/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    snippet,
                    &[],
                );
                let data = format!("{snippet}\nlet address = \"dead::beef\";");
                m.check(
                    &format!("rust-peer/{mode:?}/{i}/{j}"),
                    Gate::ALL[i % 5],
                    hint,
                    &data,
                    &[("IP", "dead::beef")],
                );
            }
        }
        for (i, ip) in [
            "dead::beef",
            "DEAD::BEEF",
            "ABC::DEF",
            "DFA::DEAD",
            "dfa::DFA",
            "E::A",
            "FE::ABCD",
            "a::b",
            "de::",
            "DFA::",
            "2001::",
            "2001:4860:4860::8888",
            "::ffff:85.214.132.117",
        ]
        .into_iter()
        .enumerate()
        {
            for (j, text) in [
                format!("let ip = \"{ip}\";"),
                format!("// peer: {ip}"),
                format!("peer = {ip};"),
                format!("endpoint = [{ip}]:443"),
                format!("https://[{ip}]/v1"),
                format!("// {ip}"),
                format!("server: `{ip}`"),
                format!("{{\"address\":\"{ip}\"}}"),
                format!("Please use {ip} as a peer."),
                format!("socket.connect(\"{ip}\")"),
                format!("let host = r#\"{ip}\"#;"),
                format!("allowlist = [\"{ip}\"];"),
                format!("use \"{ip}\";"),
                format!("// address: [{ip}]:81"),
                format!("http://[{ip}]:90"),
                format!("// use {ip} for a server"),
                format!("let peer = {ip};"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("ip-data/{mode:?}/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    HINTS[j % 4],
                    text,
                    &[("IP", ip)],
                );
            }
        }
    }
    m.finish("Rust namespaces, paths and real IPv6 boundaries");
}

#[test]
fn standards_section_numbers_are_not_addresses_but_links_can_contain_real_addresses() {
    let mut m = Matrix::new();
    for mode in [IpMode::Public, IpMode::All] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, number) in ["4.1.2.6", "1.2.3.4", "6.7.8.9", "13.2.5.4", "3.4.5.6"]
            .into_iter()
            .enumerate()
        {
            for (j,reference) in [
                format!("/// [RFC1234 Section {number}](https://www.rfc-editor.org/rfc/rfc1234#section-{number})"),
                format!("/// [RFC 1234 section {number}](https://datatracker.ietf.org/doc/html/rfc1234#section-{number})"),
                format!("// <https://www.rfc-editor.org/rfc/rfc9876.html#section-{number}>"),
                format!("See RFC1234 Section {number}."),
                format!("/// https://datatracker.ietf.org/doc/html/rfc1234#section-{number}"),
            ].iter().enumerate(){
                m.check(&format!("rfc/{i}/{j}"),Gate::ToolResult,HINTS[i%4],reference,&[]);
                let text=format!("{reference}\npeer: {number}");
                m.check_from(&format!("rfc-peer/{i}/{j}"),Gate::ALL[j],HINTS[i%4],&text,reference.len(),&[("IP",number)]);
            }
            for (j, data) in [
                format!("RFC1234 host: {number}"),
                format!("address: {number}"),
                format!("// Section {number}"),
                format!("url = https://{number}/rfc1234"),
                format!("// [RFC 1234]({number})"),
                format!("server#section-{number}"),
                format!("Please use {number} for this section."),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("ip-section/{i}/{j}"),
                    Gate::ALL[i],
                    HINTS[j % 4],
                    data,
                    &[("IP", number)],
                );
            }
        }
    }
    m.finish("RFC references and IP controls");
}

#[test]
fn ipv4_ipv6_modes_and_boundaries_keep_public_addresses() {
    let mut m = Matrix::new();
    for (mode, public, private) in [
        (IpMode::Public, true, false),
        (IpMode::All, true, true),
        (IpMode::Disabled, false, false),
    ] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, (value, is_public)) in [
            ("85.214.132.117", true),
            ("2001:4860:4860::8888", true),
            ("2001:4860::", true),
            ("de::", true),
            ("dead::beef", true),
            ("::ffff:85.214.132.117", true),
            ("127.0.0.1", false),
            ("10.2.3.4", false),
            ("192.0.2.44", false),
            ("::1", false),
            ("2001:db8::23", false),
            ("fe80::a", false),
            ("::ffff:192.168.10.1", false),
        ]
        .into_iter()
        .enumerate()
        {
            for (j, text) in [
                value.to_owned(),
                format!("let addr = \"{value}\";"),
                format!("// peer: [{value}]:443"),
                format!("ip={value}"),
                format!("🧪 {value}."),
            ]
            .iter()
            .enumerate()
            {
                let wanted = [("IP", value)];
                let include = if is_public { public } else { private };
                m.check(
                    &format!("ip/{mode:?}/{i}/{j}"),
                    Gate::RagChunk,
                    ContentHint::Code,
                    text,
                    if include { &wanted } else { &[] },
                );
            }
        }
    }
    m.finish("Address boundaries");
}

#[test]
fn namespace_syntax_is_local_and_never_waives_a_real_address() {
    let mut m = Matrix::new();
    for (i, namespace) in ["de::", "f::", "dead::", "abc::", "F::", "DB::"]
        .iter()
        .enumerate()
    {
        for (j, syntax) in [
            format!("use {namespace}*;"),
            format!("use {namespace}{{Error, Value}};"),
            format!("pub use {namespace}abc;"),
            format!("using namespace {namespace}abc;"),
            format!("let value = {namespace}abc();"),
            format!("{namespace}{{self, Error}},"),
        ]
        .iter()
        .enumerate()
        {
            for (k, ip) in [
                "dead::beef",
                "de::",
                "2001:4860::",
                "2001:4860:4860::8888",
                "::ffff:85.214.132.117",
                "85.214.132.117",
            ]
            .iter()
            .enumerate()
            {
                for (p, code) in [
                    format!("{syntax} // [{ip}]:443"),
                    format!("let peer = \"{ip}\"; {syntax}"),
                ]
                .iter()
                .enumerate()
                {
                    let at = if p == 0 {
                        code.rfind(ip).unwrap()
                    } else {
                        code.find(ip).unwrap()
                    };
                    m.check_from(
                        &format!("namespace/{i}/{j}/{k}/{p}"),
                        Gate::ALL[j % 5],
                        HINTS[k % 4],
                        code,
                        at,
                        &[("IP", ip)],
                    );
                }
            }
        }
    }
    for (i, ip) in [
        "de::",
        "dead::beef",
        "fe::abc",
        "2001:4860::",
        "2001:4860:4860::8888",
    ]
    .iter()
    .enumerate()
    {
        for (j, code) in [
            format!("Please use {ip} as peer."),
            format!("use {ip}"),
            format!("peer = {ip};"),
            format!("use \"{ip}\";"),
            format!("// {ip}"),
        ]
        .iter()
        .enumerate()
        {
            m.check(
                &format!("peer/{i}/{j}"),
                Gate::UserPrompt,
                ContentHint::Code,
                code,
                &[("IP", ip)],
            );
        }
    }
    m.finish("Module paths and address data");
}

#[test]
fn partially_hexadecimal_qualified_names_still_require_a_complete_identifier() {
    let mut m = Matrix::new();
    for mode in [IpMode::Public, IpMode::All] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, module) in ["c", "d", "ffi_d", "abc", "db", "x86_64"]
            .iter()
            .enumerate()
        {
            for (j, ty) in [
                "c_char", "c_uchar", "c_long", "c_int", "c_uint", "c_void", "D_WORD", "a_fn",
                "ab_type",
            ]
            .iter()
            .enumerate()
            {
                for (p, code) in [
                    format!("fn convert(val: {module}::{ty}) -> Result<()> {{"),
                    format!("fn read(buf: &Buf) -> *mut {module}::{ty} {{"),
                    format!("let n = count as {module}::{ty};"),
                    format!("type Handle = Option<{module}::{ty}>;"),
                    format!("pub use {module}::{ty};"),
                    format!("    pub descriptor: {module}::{ty},"),
                    format!("const ID: {module}::{ty} = 1;"),
                    format!("let size = size_of::<{module}::{ty}>();"),
                ]
                .iter()
                .enumerate()
                {
                    m.check(
                        &format!("partial-name/{mode:?}/{i}/{j}/{p}"),
                        Gate::ALL[p % 5],
                        HINTS[(i + j + p) % 4],
                        code,
                        &[],
                    );
                }
            }
        }
        for (i, ip) in ["dead::beef", "c::c", "a::b", "2001:4860::1", "DEAD::BEEF"]
            .into_iter()
            .enumerate()
        {
            for (j, text) in [
                format!("// peer: {ip}_backup"),
                format!("\"{ip}_prod\""),
                format!("ip = {ip}_1;"),
                format!("server: {ip}_addr"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("partial-peer/{mode:?}/{i}/{j}"),
                    Gate::ALL[i],
                    HINTS[j],
                    text,
                    &[("IP", ip)],
                );
            }
        }
    }
    m.finish("Qualified type names and IP suffixes");
}

#[test]
fn ffi_argument_lists_casts_and_documented_rust_patterns_are_source_references() {
    let mut m = Matrix::new();
    for mode in [IpMode::Public, IpMode::All] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i,snippet) in [
            "syscall!(fn example(c::c_int, *mut c::c_void, c::c_uint) -> c::c_int);",
            "ffi!(fn example(\n                c::c_int,\n                c::c_uint\n            ) -> c::c_int);",
            "type Pair = (*mut c::c_int, c::c_uint);",
            "pub buffer: [c::c_char; 256],",
            "const ANY: Flag = Flag(c::AF_UNSPEC as _);",
            "pub const FAMILY: Family = Family(c::AF_INET6 as _);",
            "const ACCESS = bitcast!(c::F_UNLCK);",
            "let f = send(c::F_GETLK, data);",
            "flags = c::AF_UNSPEC as _,",
            "fn new() -> [c::c_int; 2] {",
            "fn new() -> Result<*mut c::c_void> {",
            "const N: u32 = c::FD_SETSIZE as u32;",
            "pub const DEVICE: net_device_64 = net_device_64::AF_UNSPEC;",
            "pub type Data = c::c_int;",
            "pub struct Descriptor(pub(crate) c::c_int);",
            "c::c_int::try_from(value).ok()",
            "macro_rules! op { ($func:ident) => { call!(c::$func, fd) } }",
            "c::_exit(status);",
            "/// `c::c_int` is a return type.",
            "// `ptr: *mut ::c_void` is a pointer.",
            "const SPEED = flags!(c::B50);",
            "100 => Some(c::B100),",
            "c::B110 => Some(110),",
            "if speed == c::B50 {",
            "//!           E::A(ref __field_0, ref __field_1,)",
            "///     E::B(ref inner,) => {",
            "///     E::A { x: ref __field_0, .. } => {",
            "///     E::C { x: 0i32, }",
        ].into_iter().enumerate() {
            for (j,hint) in HINTS.into_iter().enumerate() {
                let gate=Gate::ALL[(i+j)%5];
                m.check(&format!("ffi/{mode:?}/{i}/{j}"),gate,hint,snippet,&[]);
                let data=format!("{snippet}\n// remote: c::c_peer");
                m.check_from(&format!("ffi-data/{mode:?}/{i}/{j}"),gate,hint,&data,data.rfind("c::c_peer").unwrap(),&[("IP","c::c")]);
            }
        }
    }
    m.finish("FFI and namespace source contexts");
}

#[test]
fn ipv6_values_survive_compact_labels_and_identifier_suffixes() {
    let mut m = Matrix::new();
    for mode in [IpMode::Public, IpMode::All] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, ip) in [
            "c::c",
            "c::AF",
            "c::B50",
            "E::A",
            "c::",
            "dead::beef",
            "fe::abc",
            "2001:4860::1",
            "::ab",
            "::ffff:85.214.132.117",
        ]
        .into_iter()
        .enumerate()
        {
            for (j, label) in [
                "ip", "peer", "IPv6", "host", "server", "address", "remote", "socket", "addr",
                "endpoint",
            ]
            .into_iter()
            .enumerate()
            {
                for (p, code) in [
                    format!("{label}:{ip}"),
                    format!("// {label}:{ip}"),
                    format!("// {label}: {ip}_backup"),
                    format!("let {label} = \"{ip}_prod\";"),
                    format!("{label} = {ip}_1;"),
                    format!("{{\"{label}\":\"{ip}\"}}"),
                    format!("// {label}: `{ip}_name`"),
                    format!("connect(\"{ip}_int\");"),
                    format!("let {label} = {ip};"),
                ]
                .iter()
                .enumerate()
                {
                    m.check(
                        &format!("compact-ip/{mode:?}/{i}/{j}/{p}"),
                        Gate::ALL[i % 5],
                        HINTS[(j + p) % 4],
                        code,
                        &[("IP", ip)],
                    );
                }
            }
        }
    }
    m.finish("IP labels, compact delimiters and suffixes");
}

#[test]
fn object_identifiers_need_both_the_declaration_and_a_valid_oid_root() {
    let mut m = Matrix::new();
    for (i, oid) in ["2.5.29.17", "2.5.4.3", "1.2.3.4", "2.5.29.35"]
        .into_iter()
        .enumerate()
    {
        for (j,code) in [
            format!("pub const szOID_TEST: &'static str = \"{oid}\";"),
            format!("pub const szOID_TEST: ::windows_sys::core::PCSTR = ::windows_sys::core::s!(\"{oid}\");"),
            format!("pub const szOID_EXAMPLE: windows_sys::core::PCSTR = windows_sys::core::s!(\"{oid}\");"),
        ].iter().enumerate() {
            m.check(&format!("oid/{i}/{j}"),Gate::ALL[j],HINTS[i],code,&[]);
            let data=format!("{code}\nlet address = \"{oid}\";");
            m.check_from(&format!("oid-then-data/{i}/{j}"),Gate::ALL[j],HINTS[i],&data,code.len(),&[("IP",oid)]);
        }
        for (j, text) in [
            format!("let szOID_TEST = \"{oid}\";"),
            format!("const PEER: &'static str = \"{oid}\";"),
            format!("// host: {oid}"),
            format!("// id-ce-fake peer: {oid}"),
            format!("// id-ce-name {oid}:443"),
            format!("pub const szOID_TEST: &'static str = \"https://{oid}/\";"),
            format!("{{\"szOID_ATTR\":\"{oid}\"}}"),
        ]
        .iter()
        .enumerate()
        {
            m.check(
                &format!("maybe-oid/{i}/{j}"),
                Gate::ALL[j % 5],
                HINTS[i],
                text,
                &[("IP", oid)],
            );
        }
    }
    for (i, text) in [
        "// id-ce-subjectAltName 2.5.29.17",
        "// id-ce-extKeyUsage 2.5.29.37.",
        "    // id-ce-keyUsage 2.5.29.15",
    ]
    .iter()
    .enumerate()
    {
        m.check(&format!("id-ce/{i}"), Gate::ALL[i], HINTS[i], text, &[]);
    }
    for (i, ip) in ["85.214.132.117", "4.5.6.7", "1.200.5.6"]
        .into_iter()
        .enumerate()
    {
        m.check(
            &format!("bad-oid/{i}"),
            Gate::ALL[i],
            HINTS[i],
            &format!("pub const szOID_TEST: &'static str = \"{ip}\";"),
            &[("IP", ip)],
        );
    }
    m.finish("OID constants and actual dotted IPv4 data");
}

#[test]
fn rust_qualified_paths_and_tightly_spaced_struct_variants_stay_code() {
    let mut m = Matrix::new();
    for mode in [IpMode::Public, IpMode::All] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, snippet) in [
            "///     A::B{ x: ref __binding_1, .. } => {",
            "//!     E::C{ a: 0usize, }",
            "///     A::C{ .. } => {}",
            "fn call() -> Result<<C::_Svc as Connect>::Connection, <C::_Svc as Connect>::Error>",
            "type Value = <A::_State as Trait>::Item;",
            "const EXISTS = c::F_OK;",
            "pub type Word = c::__word_t;",
            "const LIMIT: usize = c::c_int::MAX as usize - 1;",
            "unsafe { c::sysconf(c::_SC_PAGESIZE) as usize }",
            "unsafe { c::sysconf(c::_SC_CLK_TCK) as u64 }",
            "let _test = c::$from_struct {",
            "    fd_array: [i32; c::FD_SETSIZE],",
            "pub const FAMILY: Self = Self(c::AF_DECnet as _);",
            "pub struct Example(pub(crate) [c::cc_t; c::NCCS as usize]);",
            ".and_then(|n| c::c_int::try_from(n).ok())",
            "call(\n    c::F_GLOBAL_NOCACHE,\n    fd,\n);",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                let gate = Gate::ALL[i % 5];
                m.check(
                    &format!("ffi-compact/{mode:?}/{i}"),
                    gate,
                    hint,
                    snippet,
                    &[],
                );
                for (j, ip) in ["c::", "c::F", "c::c", "A::B", "dead::beef"]
                    .iter()
                    .enumerate()
                {
                    let text = format!("{snippet}\n// remote: {ip}_backup");
                    m.check_from(
                        &format!("ffi-ip/{mode:?}/{i}/{j}"),
                        gate,
                        hint,
                        &text,
                        snippet.len(),
                        &[("IP", ip)],
                    );
                }
            }
        }
        for (i, (text, ip)) in [
            ("/// peer: A::B{ x: 1 }", "A::B"),
            ("// remote: C::_Svc as Trait", "C::"),
            ("\"c::F_OK\"", "c::F"),
            ("// server: c::AF_DECnet", "c::AF"),
            ("// address: c::FD_SETSIZE", "c::FD"),
            ("\"c::__word_t\"", "c::"),
            ("const peer = \"c::c_int::MAX\";", "c::c"),
            ("// ip: c::F_GLOBAL_NOCACHE,", "c::F"),
        ]
        .into_iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("ffi-labeled/{mode:?}/{i}"),
                    Gate::ALL[i % 5],
                    hint,
                    text,
                    &[("IP", ip)],
                );
            }
        }
    }
    m.finish("Rust variant paths and FFI names versus labeled IPs");
}

#[test]
fn architecture_paths_in_docs_still_require_the_module_name_and_source_context() {
    let mut m = Matrix::new();
    for mode in [IpMode::Public, IpMode::All] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, arch) in ["x86_64", "x86_32", "wasm_32", "wasm_64"]
            .iter()
            .enumerate()
        {
            for (j, item) in ["abc", "def", "AB", "DEAD", "b", "f32"].iter().enumerate() {
                let ip = format!("{}::{item}", arch.split_once('_').unwrap().1);
                for (p, example) in [
                    format!("// the '64' in {arch}::{item}. Recover the identifier first."),
                    format!("/// See `{arch}::{item}` for more."),
                    format!("//! Use `core::arch::{arch}::{item}`."),
                    format!("use {arch}::{item};"),
                    format!("let code = {arch}::{item}();"),
                ]
                .iter()
                .enumerate()
                {
                    let gate = Gate::ALL[p];
                    let hint = HINTS[(i + j + p) % 4];
                    m.check(
                        &format!("arch-path/{mode:?}/{i}/{j}/{p}"),
                        gate,
                        hint,
                        example,
                        &[],
                    );
                    let mixed = format!("{example}\n// server: {ip}");
                    m.check_from(
                        &format!("arch-path-peer/{mode:?}/{i}/{j}/{p}"),
                        gate,
                        hint,
                        &mixed,
                        example.len(),
                        &[("IP", &ip)],
                    );
                }
                for (p, snippet) in [
                    format!("// the '64' in {ip}."),
                    format!("// peer: {arch}::{item}."),
                    format!("// host_{ip}."),
                    format!("/// The server is `{ip}`."),
                    format!("let addr = \"{arch}::{item}\";"),
                    format!("addr={arch}::{item}"),
                    format!("{{\"ip\":\"{arch}::{item}\"}}"),
                    format!("// endpoint: `{arch}::{item}`."),
                ]
                .iter()
                .enumerate()
                {
                    m.check(
                        &format!("arch-peer/{mode:?}/{i}/{j}/{p}"),
                        Gate::ALL[p % 5],
                        HINTS[(i + j + p) % 4],
                        snippet,
                        &[("IP", &ip)],
                    );
                }
            }
        }
    }
    m.finish("Architecture namespaces and adjacent addresses");
}

#[test]
fn abbreviated_sections_do_not_change_ips_with_ports_or_neighboring_hosts() {
    let mut m = Matrix::new();
    for mode in [IpMode::All, IpMode::Public] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, section) in ["4.2.1.11", "1.2.3.4", "13.2.5.4", "3.4.5.6"]
            .into_iter()
            .enumerate()
        {
            for (j, head) in [
                "RFC 1234 §",
                "rfc1234 § ",
                "RFC 1234 section §",
                "RFC1234 Section § ",
                "RFC 1234 §4.1.1, §",
                "RFC 1234 Section ",
                "RFC 1234 section ",
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[(i + j) % 5];
                for (p, lead) in ["// ", "/// ", "See ", "# ", "/* "].iter().enumerate() {
                    let reference = format!("{lead}{head}{section}");
                    let id = format!("section-symbol/{i}/{j}/{p}");
                    for hint in HINTS {
                        m.check(&id, gate, hint, &format!("{reference}:"), &[]);
                        m.check_from(
                            &format!("peer/{id}"),
                            gate,
                            hint,
                            &format!("{reference}, peer: {section}"),
                            reference.len(),
                            &[("IP", section)],
                        );
                        for tail in [":443", "/24"] {
                            m.check(
                                &format!("host/{id}"),
                                gate,
                                hint,
                                &format!("{reference}{tail}"),
                                &[("IP", section)],
                            );
                        }
                    }
                }
            }
            for (j, head) in [
                "§",
                "RFC §",
                "RFC v2 §",
                "XRFc1234 §",
                "RFC1234567 §",
                "RFC1234 § Server: ",
                "RFC1234\n// §",
                "// Section §",
            ]
            .iter()
            .enumerate()
            {
                for hint in HINTS {
                    m.check(
                        &format!("ambiguous-section/{i}/{j}"),
                        Gate::ALL[j % 5],
                        hint,
                        &format!("{head}{section}"),
                        &[("IP", section)],
                    );
                }
            }
        }
    }
    m.finish("RFC section symbols, qualified hosts and adjacent addresses");
}

#[test]
fn object_identifier_comment_syntax_requires_the_whole_object_and_valid_root() {
    let mut m = Matrix::new();
    for mode in [IpMode::All, IpMode::Public] {
        m.stage1 = Stage1Detector::default().with_ip_mode(mode);
        for (i, (number, valid)) in [
            ("1.3.101.112", true),
            ("2.5.29.17", true),
            ("1.39.128.22", true),
            ("2.255.42.21", true),
            ("1.40.1.1", false),
            ("8.8.8.8", false),
            ("4.2.1.10", false),
            ("3.5.29.17", false),
        ]
        .into_iter()
        .enumerate()
        {
            let expected = vec![("IP", number)];
            for (j, (text, oid)) in [
                (format!("/// OBJECT_IDENTIFIER {{ {number} }}"), true),
                (format!("// OID {number} -- synthetic extension"), true),
                (format!("// OID {number}:443 -- host"), false),
                (format!("// OID {number}/24"), false),
                (format!("let oid = \"{number}\";"), false),
                (format!("// IP {number} -- peer"), false),
                (format!("/// OBJECT_IDENTIFIER {{ {number}"), false),
                (
                    format!("/// OBJECT_IDENTIFIER {{ {number} }} trailing"),
                    false,
                ),
                (format!("// OID host: {number}"), false),
                (format!("OID {number}"), false),
            ]
            .into_iter()
            .enumerate()
            {
                let id = format!("doc-oid/{i}/{j}");
                for hint in HINTS {
                    let gate = Gate::ALL[(i + j) % 5];
                    if valid && oid {
                        m.check(&id, gate, hint, &text, &[]);
                        m.check_from(
                            &format!("peer/{id}"),
                            gate,
                            hint,
                            &format!("{text}\n// host: {number}"),
                            text.len(),
                            &expected,
                        );
                    } else {
                        m.check(&id, gate, hint, &text, &expected);
                    }
                }
            }
        }
    }
    m.finish("Object identifier documentation and host controls");
}
