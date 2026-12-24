//! Synthetic verified index, mask, ruler and arithmetic-table fixtures.
use super::*;

#[test]
fn complete_counted_index_macros_are_not_a_payment_card_or_phone_number() {
    let mut m = Matrix::new();
    for count in 8..=96 {
        for (j, gap) in [" ", "  ", "\t"].iter().enumerate() {
            let row = (0..count)
                .map(|k| k.to_string())
                .collect::<Vec<_>>()
                .join(gap);
            for (p, syntax) in [
                format!("    {count} => ({row})"),
                format!("/// {count}=>({row}),"),
                format!("impl_items! {{\n    {count} => ({row})\n}}"),
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[count % 5];
                let hint = HINTS[(j + p) % 4];
                m.check(&format!("index/{count}/{j}/{p}"), gate, hint, syntax, &[]);
                let text = format!(
                    "{syntax}\n// Kundendaten: 1237 010180\n// 030/555-0192\n// 4242 4242 4242 4242"
                );
                m.check(
                    &format!("index-data/{count}/{j}/{p}"),
                    gate,
                    hint,
                    &text,
                    &[
                        ("SVNR_AT", "1237 010180"),
                        ("TELEFON", "030/555-0192"),
                        ("KREDITKARTE", "4242 4242 4242 4242"),
                    ],
                );
            }
        }
    }
    for (i, (row, tag, raw)) in [
        ("8 => (0 3 0 5 5 5 0 1)", "TELEFON", "0 3 0 5 5 5 0 1"),
        ("9 => (0 1 2 3 4 5 6 7)", "TELEFON", "0 1 2 3 4 5 6 7"),
        ("8 => (0 1 2 3 4 5 6 7", "TELEFON", "0 1 2 3 4 5 6 7"),
        (
            "4 => (4242 4242 4242 4242)",
            "KREDITKARTE",
            "4242 4242 4242 4242",
        ),
        ("2 => (1237 010180)", "SVNR_AT", "1237 010180"),
        ("// 0 1 2 3 4 5 6 7 8 9", "TELEFON", "0 1 2 3 4 5 6 7 8 9"),
        ("Tel: 0 1 2 3 4 5 6 7 8 9", "TELEFON", "0 1 2 3 4 5 6 7 8 9"),
    ]
    .into_iter()
    .enumerate()
    {
        for hint in HINTS {
            m.check(
                &format!("modified-index/{i}"),
                Gate::ALL[i % 5],
                hint,
                row,
                &[(tag, raw)],
            );
        }
    }
    m.finish("Counted index macros and changed rows");
}

#[test]
fn table_columns_and_bit_masks_need_an_exact_code_shape() {
    let mut m = Matrix::new();
    for (i, code) in [
        "/// 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9",
        "/// 0 1 2 3 4 5 6 7 8 9 A B C D E F 0 1 2 3 4 5 6 7 8 9",
        "// 0 1 2 3 4 5 6 7 8 9 a b c d e f",
        "A1 =  0    0    0         0        00000111      0",
        "A0 =  0    0    00000110  0        00000001      0",
        "C1 = 00000111  00000111     00000111  00000111     0",
        "    bits:   00100001 00000000 ... 11000000 00000000 00000001 ... 00000000",
        "    byte:      31       30           16       15       14            0",
        "    offset:    15       14           0        15       14            0",
        "    buckets:  8-15     8-15         8-15      0-7      0-7           0-7",
        "pub const ACCESS_FLAG_SHARE: i32 = 524288;\npub const ACCESS_FLAG_RAW: i32 = 1073741824;",
        "pub const CHANNEL_READ: u32 = 2147483648;\npub const CHANNEL_WRITE: i32 = 1073741824;",
        "const MY_MASK_A: u32 = 1073741824;\nconst MY_MASK_B: u32 = 32768;",
        "assert_eq!(format!(\"{buffer:x?}\"), \"050401020300aaabccddee000000010101010101\");",
    ]
    .iter()
    .enumerate()
    {
        for (j, hint) in HINTS.into_iter().enumerate() {
            m.check(
                &format!("columns/{i}/{j}"),
                Gate::ALL[i % 5],
                hint,
                code,
                &[],
            );
            let data = format!("{code}\n// phone: 0504010203\n// 1073741824");
            m.check_from(
                &format!("columns-data/{i}/{j}"),
                Gate::ALL[(i + j) % 5],
                hint,
                &data,
                code.len(),
                &[("TELEFON", "0504010203"), ("SVNR_AT", "1073741824")],
            );
        }
    }
    for (i, (text, tag, value)) in [
        (
            "const CUSTOMER_ID: i32 = 1073741824;",
            "SVNR_AT",
            "1073741824",
        ),
        (
            "pub const A_FIRST: i32 = 7;\npub const A_OTHER: i32 = 1073741824;",
            "SVNR_AT",
            "1073741824",
        ),
        (
            "const A_FIRST: u32 = 32768;\nconst B_SECOND: i32 = 1073741824;",
            "SVNR_AT",
            "1073741824",
        ),
        (
            "pub const FLAG_A: u32 = 2147483648;\npub const FLAG_B: u32 = 1237010180;",
            "SVNR_AT",
            "1237010180",
        ),
        (
            "/// 0 1 2 3 4 5 6 7 8 9 a b c d f",
            "TELEFON",
            "0 1 2 3 4 5 6 7 8 9",
        ),
        (
            "//  4242    4242    4242    4242",
            "KREDITKARTE",
            "4242    4242    4242    4242",
        ),
        ("buckets:  1237   010180", "SVNR_AT", "1237   010180"),
        (
            "offset:   030    555     0192",
            "TELEFON",
            "030    555     0192",
        ),
        (
            "C1 = 5555  5555  5555  4444",
            "KREDITKARTE",
            "5555  5555  5555  4444",
        ),
        (
            "A1 = 0    3    0     555    0192",
            "TELEFON",
            "0    3    0     555    0192",
        ),
        (
            "let n = \"050401020300aaabccddee000000010101010101\";",
            "TELEFON",
            "050401020300",
        ),
        ("let n = \"0504010203\";", "TELEFON", "0504010203"),
        (
            "/// 0 1 2 3 4 5 6 7 8 9 a b c d e f 030/555-0192",
            "TELEFON",
            "030/555-0192",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        m.check(
            &format!("columns-protected/{i}"),
            Gate::ALL[i % 5],
            HINTS[i % 4],
            text,
            &[(tag, value)],
        );
    }
    m.finish("Index rulers, bit columns and mask provenance");
}

#[test]
fn base_prefixed_constants_and_paths_are_not_contacts_or_identifiers() {
    let mut m = Matrix::new();
    for token in [
        "0x0504010203",
        "0X0504010203",
        "0x0504010203_u64",
        "0xA0504010203FF",
        "0xAA_0504010203",
        "0b0101010101010101",
        "0o0504010203",
        "0x1237010180",
        "0x86095742719",
        "0x7561234567897",
        "0x4242424242424242",
    ] {
        for (i, (left, right)) in [
            ("", ""),
            ("let x = ", ";"),
            ("fn foo() { use_it(", "); }"),
            ("mask |= ", " << 3;"),
            ("/// assert_eq!(", ", n);"),
        ]
        .iter()
        .enumerate()
        {
            let code = format!("{left}{token}{right}");
            m.check(
                &format!("base/{token}/{i}"),
                Gate::RagChunk,
                ContentHint::Unknown,
                &code,
                &[],
            );
        }
    }
    for module in ["de", "db", "abc", "dead", "F", "Face", "x86_64"] {
        for (i, code) in [
            format!("use {module}::{{self, Error}};"),
            format!("use {module}::*;"),
            format!("use {module}::abc;"),
            format!("use core::{module}::def::{{Field}};"),
            format!("{module}::{{self, Item}},"),
            format!("let x = {module}::abc();"),
        ]
        .iter()
        .enumerate()
        {
            m.check(
                &format!("path/{module}/{i}"),
                Gate::ToolResult,
                ContentHint::Unknown,
                code,
                &[],
            );
        }
    }
    m.finish("Radix literals and module paths");
}

#[test]
fn checksummed_pii_and_contacts_in_code_are_not_exempt() {
    let mut m = Matrix::new();
    for (i, (kind, value)) in [
        ("IBAN", IBAN),
        ("IBAN", "ES91 2100 0418 4502 0005 1332"),
        ("IBAN", "de89-3704-0044-0532-0130-00"),
        ("STEUER_ID", "86-095-742-719"),
        ("STEUER_ID", "31324567383"),
        ("STEUERNUMMER", "143/123/45678"),
        ("STEUERNUMMER", "123/4567/8910"),
        ("UST_ID", "DE123456788"),
        ("UST_ID", "ATU13585627"),
        ("UST_ID", "CHE-116.281.710 MWST"),
        ("SVNR_AT", "1237 010180"),
        ("SVNR_AT", "1237010180"),
        ("AHV_CH", "756.1234.5678.97"),
        ("KREDITKARTE", "4242-4242 4242 4242"),
        ("KREDITKARTE", "5555555555554444"),
        ("TELEFON", "030/555-0192"),
        ("TELEFON", "0049 (0)30 5550192"),
        ("TELEFON", "+43 1 5550188"),
        ("TELEFON", "+41 44 555 01 77"),
        ("TELEFON", "0504010203"),
        ("EMAIL", EMAIL),
        ("EMAIL", "fixture+QA@EXAMPLE.TEST"),
        ("IP", "85.214.132.117"),
        ("IP", "2001:4860::8888"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("// ", ""),
            ("/* ", " */"),
            ("# ", "\n"),
            ("/// ", "\r\n"),
            ("\t🧪 ", "!"),
            ("const x = \"", "\";"),
            ("f('", "');"),
            ("let s = r#\"", "\"#;"),
            ("const v = `", "`;"),
            ("{\"value\":\"", "\"}"),
            ("```rust\n// ", "\n```"),
            ("TOKEN => Ok(\"", "\"),"),
            ("key: Option<KeyOrIdx<'de>>, // ", "\n"),
            ("buf.put_int(0x0504010203, 3); // ", "\n"),
        ]
        .iter()
        .enumerate()
        {
            let text = format!("{before}{value}{after}");
            for gate in Gate::ALL {
                m.check_from(
                    &format!("pii/{kind}/{i}/{j}"),
                    gate,
                    HINTS[(i + j) % 4],
                    &text,
                    before.len(),
                    &[(kind, value)],
                );
            }
        }
    }
    m.finish("Structured PII in code");
}

#[test]
fn computed_integer_tables_have_no_customer_data_but_tampered_tables_are_scanned() {
    // Decimal representations of limbs in a repeated-squaring table can pass SVNR
    // and Luhn by chance. There is no general exemption for numeric arrays.
    let mut m = Matrix::new();
    let powers32 = "const BASE_1: [u32; 1] = [5];\nconst BASE_2: [u32; 1] = [25];\nconst BASE_3: [u32; 1] = [625];\nconst BASE_4: [u32; 1] = [390625];\nconst BASE_5: [u32; 2] = [2264035265, 35];";
    let powers64 = "const COEFF_1: [u64; 1] = [5];\nconst COEFF_2: [u64; 1] = [25];\nconst COEFF_3: [u64; 1] = [625];\nconst COEFF_4: [u64; 1] = [390625];\nconst COEFF_5: [u64; 1] = [152587890625];\nconst COEFF_6: [u64; 2] = [3273344365508751233, 1262];\nconst COEFF_7: [u64; 3] = [7942358959831785217, 16807427164405733357, 1593091];\nconst COEFF_8: [u64; 5] = [279109966635548161, 2554917779393558781, 14124656261812188652, 11976055582626787546, 2537941837315];\nconst COEFF_9: [u64; 10] = [\n13750482914757213185, 1302999927698857842, 14936872543252795590, 2788415840139466767, 2095640732773017264, 7205570348933370714, 7348167152523113408, 9285516396840364274, 6907659600622710236, 349175,\n];";
    for hint in HINTS {
        for (i, table) in [powers32, powers64].iter().enumerate() {
            m.check(&format!("computed/{i}"), Gate::RagChunk, hint, table, &[]);
            let after = format!("{table}\n// {IBAN}\nlet s = \"{KEY}\";");
            m.check(
                &format!("computed-mixed/{i}"),
                Gate::RagChunk,
                hint,
                &after,
                &[("IBAN", IBAN), ("API_KEY", KEY)],
            );
        }
        m.check(
            "mutated-svnr",
            Gate::ToolResult,
            hint,
            &powers32.replace("2264035265", "1237010180"),
            &[("SVNR_AT", "1237010180")],
        );
        m.check(
            "mutated-card",
            Gate::ToolResult,
            hint,
            &powers64.replace("9285516396840364274", "4242424242424242"),
            &[("KREDITKARTE", "4242424242424242")],
        );
        m.check(
            "disconnected",
            Gate::ToolResult,
            hint,
            &powers32.replace("390625", "390626"),
            &[("SVNR_AT", "2264035265")],
        );
    }
    m.finish("Arithmetic constants and tampered neighbors");
}

#[test]
fn all_iban_country_lengths_and_separators_survive_code_neighbors() {
    let mut m = Matrix::new();
    for (codes, len) in [
        ("NO", 15),
        ("BE", 16),
        ("DK FI FO GL NL", 18),
        ("MK SI", 19),
        ("AT EE LT LU", 20),
        ("CH HR LI LV", 21),
        ("BG DE GB IE ME RS VA", 22),
        ("GI", 23),
        ("AD CZ ES MD RO SE SK", 24),
        ("PT", 25),
        ("IS", 26),
        ("FR GR IT MC SM", 27),
        ("AL CY HU PL", 28),
        ("MT", 31),
    ] {
        for cc in codes.split_whitespace() {
            // Derive independent check digits for a synthetic, zero-filled BBAN.
            let country = cc
                .bytes()
                .fold(0u32, |acc, b| acc * 100 + u32::from(b - b'A' + 10));
            let compact = format!("{cc}{:02}{}", 98 - country * 100 % 97, "0".repeat(len - 4));
            for (i, sep) in ["", " ", "-", "\t", "\u{a0}", "\u{2009}", "\u{202f}"]
                .iter()
                .enumerate()
            {
                let value = compact
                    .as_bytes()
                    .chunks(4)
                    .map(|s| std::str::from_utf8(s).unwrap())
                    .collect::<Vec<_>>()
                    .join(sep);
                for (j, (before, after)) in [
                    ("let v = \"", "\";"),
                    ("// 🧪vor", "Überweisung"),
                    ("/* ", " */"),
                    ("TOKEN => Ok(\"", "\"),"),
                ]
                .iter()
                .enumerate()
                {
                    let text = format!("{before}{value}{after}");
                    m.check(
                        &format!("iban/{cc}/{i}/{j}"),
                        Gate::ALL[(i + j) % 5],
                        HINTS[j],
                        &text,
                        &[("IBAN", &value)],
                    );
                }
            }
        }
    }
    m.finish("IBAN length and grouping");
}

#[test]
fn literal_boundaries_require_the_entire_number_and_keep_neighbors() {
    let mut m = Matrix::new();
    for (i, (tag, digits)) in [
        ("TELEFON", "0504010203"),
        ("AHV_CH", "7561234567897"),
        ("KREDITKARTE", "4242424242424242"),
        ("STEUER_ID", "86095742719"),
        ("SVNR_AT", "1237010180"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, prefix) in ["0x", "0X", "0xAA_", "0xdead_", "0x_"].iter().enumerate() {
            for (k, suffix) in ["", "FF", "_u64", "u128", "ULL", "n"].iter().enumerate() {
                let literal = format!("{prefix}{digits}{suffix}");
                for (p, code) in [
                    format!("let mask = {literal}; // {digits}"),
                    format!("assert_eq!({literal}, {digits});"),
                    format!("let expected = {digits}; let value = {literal};"),
                    format!("// {digits}\r\n\t🧪 {literal}"),
                ]
                .iter()
                .enumerate()
                {
                    let at = if p < 2 {
                        code.rfind(digits).unwrap()
                    } else {
                        code.find(digits).unwrap()
                    };
                    m.check_from(
                        &format!("radix/{i}/{j}/{k}/{p}"),
                        Gate::ALL[i],
                        HINTS[p],
                        code,
                        at,
                        &[(tag, digits)],
                    );
                }
            }
        }
        for (j, prefix) in [
            "0x ", "0x:", "0x\n", "prefix0x", "0xZZ_", "0b", "0X/", "0x. ",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("{prefix}{digits}");

            m.check(
                &format!("plain/{i}/{j}"),
                Gate::RagChunk,
                HINTS[j % 4],
                &code,
                &[(tag, digits)],
            );
        }
    }
    for (i, code) in [
        "0x4242-4242-4242-4242",
        "0x1237 010180",
        "0x86-095-742-719",
        "0x756.1234.5678.97",
        "0x030/555-0192",
    ]
    .iter()
    .enumerate()
    {
        let tag = ["KREDITKARTE", "SVNR_AT", "STEUER_ID", "AHV_CH", "TELEFON"][i];
        m.check(
            &format!("partial/{i}"),
            Gate::ToolResult,
            ContentHint::Code,
            code,
            &[(tag, &code[2..])],
        );
    }
    m.finish("Radix boundaries and adjacent PII");
}

#[test]
fn adjacent_iso_dates_cannot_be_joined_into_an_identifier() {
    let mut m = Matrix::new();
    for (i, year) in [1999, 2000, 2023, 2024, 2026, 2038, 2099]
        .iter()
        .enumerate()
    {
        for month in 1..=12 {
            for (j, sep) in [" ", "  ", "\t", "\u{a0}", "\u{202f}"].iter().enumerate() {
                let dates = format!(
                    "{year}-{month:02}-01{sep}{year}-{month:02}-02{sep}{year}-{month:02}-03"
                );
                let label = format!("dates/{year}/{month}/{j}");
                m.check(&label, Gate::ALL[j], HINTS[i % 4], &dates, &[]);
                for (tag, number) in [
                    ("KREDITKARTE", "4242 4242 4242 4242"),
                    ("KREDITKARTE", "5555555555554444"),
                    ("SVNR_AT", "1237010180"),
                    ("TELEFON", "0504010203"),
                ] {
                    for (k, code) in [format!("{dates} {number}"), format!("{number} {dates}")]
                        .iter()
                        .enumerate()
                    {
                        m.check(
                            &format!("{label}/{tag}/{k}"),
                            Gate::ALL[j],
                            HINTS[i % 4],
                            code,
                            &[(tag, number)],
                        );
                    }
                }
            }
        }
    }
    // A card grouped like incomplete or invalid dates is still a card.
    for value in [
        "4242-42-42 4242-42-42",
        "5555-55-55 5555-44-44",
        "4242-42-42 4242 4242",
    ] {
        m.check(
            "invalid-dates",
            Gate::UserPrompt,
            ContentHint::Unknown,
            value,
            &[("KREDITKARTE", value)],
        );
    }
    m.finish("Calendar runs and sensitive numbers");
}

#[test]
fn code_and_punctuation_cannot_create_empty_international_numbers_or_hide_contacts() {
    let mut m = Matrix::new();
    for (i, prefix) in [
        "// ",
        "/// ",
        "//// ",
        "//",
        "//! ",
        "let n = 0xff; // ",
        "/* ",
        "# ",
        "- ",
        " * ",
        "/// - ",
        "///\t",
        "//\u{00a0}",
        "//\u{202f}",
    ]
    .iter()
    .enumerate()
    {
        for (j, phone) in [
            "030/555-0192",
            "0504010203",
            "0151 555 0192",
            "0049 (0)30 5550192",
            "+41 44 555 01 77",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("{prefix}{phone}");
            m.check(
                &format!("comment-phone/{i}/{j}"),
                Gate::ALL[j],
                HINTS[i % 4],
                &code,
                &[("TELEFON", phone)],
            );
        }
    }
    for (i, code) in [
        "Please reuse dead::beef;",
        "peer: dead::beef;",
        "please use dead::beef;",
        "we use dead::beef;",
        "log: use dead::beef;",
    ]
    .iter()
    .enumerate()
    {
        m.check(
            &format!("data-peer/{i}"),
            Gate::RagChunk,
            ContentHint::Unknown,
            code,
            &[("IP", "dead::beef")],
        );
    }
    for (i, code) in [
        "+4900-01-01 4900-01-02",
        "004900-01-01 4900-01-02",
        "+4100-12-30 4100-12-31",
        "+4300-04-04 4300-04-05",
    ]
    .iter()
    .enumerate()
    {
        m.check(
            &format!("date-prefix/{i}"),
            Gate::ToolResult,
            ContentHint::Code,
            code,
            &[],
        );
    }
    m.finish("Comment markers, ports and calendar boundaries");
}

#[test]
fn arithmetic_tables_require_provenance_exact_lengths_and_canonical_digits() {
    // Synthetic powers of seven in little-endian 32-bit words. One of the
    // computed words happens to match the SVNR checksum.
    let table = "const F_0: [u32; 1] = [7];
const F_1: [u32; 1] = [49];
const F_2: [u32; 1] = [2401];
const F_3: [u32; 1] = [5764801];
const F_4: [u32; 2] = [2768600449, 7737];
const F_5: [u32; 3] = [1855011585, 809251672, 59871144];
const F_6: [u32; 6] = [3233510913, 429135816, 2162242590, 3594221799, 4265959880, 834593];";
    let mut m = Matrix::new();
    for hint in HINTS {
        for (i, clean) in [
            table.to_owned(),
            table.replace("F_", "COEFFICIENT_"),
            table.replace('\n', "\r\n    "),
        ]
        .iter()
        .enumerate()
        {
            m.check(&format!("math/clean/{i}"), Gate::RagChunk, hint, clean, &[]);
        }
        let expected = [("SVNR_AT", "4265959880")];
        for (i, (old, new)) in [
            ("[7]", "[1]"),
            ("[49]", "[50]"),
            ("[2401]", "[02401]"),
            ("[5764801]", "[5764801, 0]"),
            ("u32; 2", "u32; 3"),
            ("u32; 3", "u64; 3"),
            ("u32; 3", "u32; 1234567890123456789012345"),
            ("1855011585", "1_855_011_585"),
            ("7737", "4294967296"),
            ("59871144", "18446744073709551616"),
            ("834593", "834594"),
            ("const F_5", "// gap\nconst F_5"),
            ("F_6", "6BAD"),
            ("u32; 6", "u16; 6"),
            ("const F_0", "let F_0"),
            ("834593", "834593, /* gap */"),
        ]
        .into_iter()
        .enumerate()
        {
            let code = table.replace(old, new);
            assert_ne!(code, table);
            m.check(
                &format!("math/mutated/{i}"),
                Gate::RagChunk,
                hint,
                &code,
                &expected,
            );
        }
        let data = format!("{table}\nconst DATA: [u32; 2] = [4265959880, 1237010180];");
        m.check_from(
            "math/data",
            Gate::ToolResult,
            hint,
            &data,
            table.len(),
            &[("SVNR_AT", "4265959880"), ("SVNR_AT", "1237010180")],
        );
        let secret = table.replace("834593", &format!("834593 /* {KEY} */"));
        m.check(
            "math/secret",
            Gate::ToolResult,
            hint,
            &secret,
            &[expected[0], ("API_KEY", KEY)],
        );
    }
    m.finish("Verified constants and malformed tables");
}

#[test]
fn geometric_progressions_require_each_element_to_be_valid() {
    let mut m = Matrix::new();
    let powers: Vec<_> = (0..28).map(|p| 5u64.pow(p).to_string()).collect();
    let body = powers.join(",\n    ");
    let text = format!("pub(crate) const TABLE: [u64; 28] = [\n    {body},\n];");
    for hint in HINTS {
        m.check("powers-five", Gate::RagChunk, hint, &text, &[]);
        for i in [0, 1, 2, 7, 10, 20, 27] {
            let mut mutated = powers.clone();
            mutated[i] = "4242424242424242".to_owned();
            let changed = text.replace(&body, &mutated.join(",\n    "));
            let expected: Vec<_> = mutated
                .iter()
                .filter(|n| (13..=19).contains(&n.len()))
                .filter(|n| {
                    let sum: u32 = n
                        .bytes()
                        .rev()
                        .enumerate()
                        .map(|(i, b)| {
                            let v = u32::from(b - b'0') * if i % 2 == 1 { 2 } else { 1 };
                            v / 10 + v % 10
                        })
                        .sum();
                    sum % 10 == 0
                })
                .map(|n| ("KREDITKARTE", n.as_str()))
                .collect();
            assert!(expected.contains(&("KREDITKARTE", "4242424242424242")));
            m.check(
                &format!("mutated/{i}"),
                Gate::RagChunk,
                hint,
                &changed,
                &expected,
            );
        }
    }
    m.finish("Small arithmetic constants and inserted data");
}

#[test]
fn padded_macro_sequences_and_diagram_rulers_need_a_complete_structure() {
    let mut m = Matrix::new();
    for (i, n) in [16, 24, 32, 48, 64, 96].into_iter().enumerate() {
        let row = (1..=n).map(|k| format!("{k:02}")).collect::<Vec<_>>();
        let row = row
            .chunks(10)
            .map(|cells| cells.join(" "))
            .collect::<Vec<_>>()
            .join("\n    ");
        for (j, name) in ["array_impls", "define_sizes", "test_rows"]
            .into_iter()
            .enumerate()
        {
            let code = format!("{name}! {{\n    {row}\n}}");
            for (p, gap) in [" ", "  ", "\t"].iter().enumerate() {
                let text = code.replace(" ", gap);
                m.check(
                    &format!("padded/{i}/{j}/{p}"),
                    Gate::ALL[i % 5],
                    HINTS[j],
                    &text,
                    &[],
                );
                let data = format!("{text}\n// 4242 4242 4242 4242");
                m.check(
                    &format!("padded-data/{i}/{j}/{p}"),
                    Gate::ALL[j],
                    HINTS[p],
                    &data,
                    &[("KREDITKARTE", "4242 4242 4242 4242")],
                );
            }
        }
    }
    for (i, len) in [16, 32, 64].into_iter().enumerate() {
        let scale = (0..len)
            .map(|k| (k % 10).to_string())
            .collect::<Vec<_>>()
            .join(" ");
        for (j, comment) in ["//", "///", "//!"].into_iter().enumerate() {
            let code = format!("{comment}    {scale}\n{comment}   +{}", "-+".repeat(len));
            m.check(
                &format!("bit-diagram/{i}/{j}"),
                Gate::ALL[j],
                HINTS[i],
                &code,
                &[],
            );
        }
    }
    m.finish("Numbered lists in macros and bit diagrams");
}

#[test]
fn incomplete_or_modified_macros_and_rulers_preserve_the_data() {
    for (i,(text,tag,value)) in [
        ("other! {\n 01 02 03 04 05 06 07 08 09 10\n 11 12 13 14 15 16 17 18 19 20\n 4242 4242 4242 4242\n}","KREDITKARTE","4242 4242 4242 4242"),
        ("macro! {\n 01 02 03 04 05 06 07 08 09 10\n 1237 010180\n}","SVNR_AT","1237 010180"),
        ("// 0 1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7", "TELEFON","0 1 2 3 4 5 6 7"),
        ("/// 0 1 2 3 4 5 6 7 8 9\n/// +-+-+-+-+-+-+-+-+", "TELEFON","0 1 2 3 4 5 6 7 8 9"),
        ("// 0 1 2 3 4 5 6 7 8 9", "TELEFON","0 1 2 3 4 5 6 7 8 9"),
        ("rows! {\n 01 02 03 04 05 06 07 08 09 10\n 11 12 13 14 15 16 17 18 19 38\n}","KREDITKARTE","13 14 15 16 17 18 19 38"),
        ("rows! {\n 01 02 03 04 05 06 07 08 09 10\n 11 12 13 14 15 16 17 18 19 20\n 21 24\n}","KREDITKARTE","13 14 15 16 17 18 19 20"),
    ].into_iter().enumerate() {
        // Other chance matches in an invalid table also remain eligible.
        let result=Stage1Detector::default().detect(&ScanInput::new(text,Gate::ALL[i%5])).unwrap();
        assert!(result.iter().any(|f| f.entity_type.tag()==tag && text.get(f.span.start()..f.span.end())==Some(value)), "modified ruler {i}");
    }
    eprintln!("Mutated diagrams and incomplete lists: 7 checks, 0 failures");
}

#[test]
fn code_words_do_not_satisfy_numeric_iban_fields_by_chance() {
    let mut m = Matrix::new();
    for (i, comment) in [
        "//! Linux only (LoongArch64 does not support OS-independent feature detection)",
        "// of 32 kB and less. We choose 64 kiB output to avoid significant overhead;",
    ]
    .iter()
    .enumerate()
    {
        for (j, hint) in HINTS.into_iter().enumerate() {
            m.check(
                &format!("accidental-iban/{i}/{j}"),
                Gate::ALL[j],
                hint,
                comment,
                &[],
            );
        }
    }
    for (i, (cc, local)) in [
        ("CH", "12345ABCD12345678"),
        ("CH", "00000abcdefghijkl"),
        ("SE", "00000000000000000000"),
        ("SE", "12345678901234567890"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = local
            .bytes()
            .chain(cc.bytes())
            .chain([b'0'; 2])
            .fold(0u32, |rem, b| {
                (if b.is_ascii_digit() {
                    rem * 10 + u32::from(b - b'0')
                } else {
                    rem * 100 + u32::from(b.to_ascii_uppercase() - b'A' + 10)
                }) % 97
            });
        let value = format!("{cc}{:02}{local}", 98 - n);
        for (j, gap) in ["", " ", "-", "\u{2009}"].iter().enumerate() {
            let grouped = value
                .as_bytes()
                .chunks(4)
                .map(|raw| std::str::from_utf8(raw).unwrap())
                .collect::<Vec<_>>()
                .join(gap);
            for (p, prefix) in ["//", "// prefix", "let num = \"", "//! Linux only (LoongAr"]
                .iter()
                .enumerate()
            {
                let code = format!("{prefix}{grouped}End");
                m.check(
                    &format!("iban-bban/{i}/{j}/{p}"),
                    Gate::ALL[p],
                    HINTS[i],
                    &code,
                    &[("IBAN", &grouped)],
                );
            }
        }
    }
    m.finish("Numeric IBAN fields and adjacent words");
}

#[test]
fn a_column_label_cannot_exempt_arbitrary_groups_of_digits() {
    let mut m = Matrix::new();
    for (i, label) in ["byte", "offset", "buckets"].iter().enumerate() {
        for (j, prefix) in ["", "    ", "// ", "/// "].iter().enumerate() {
            for (k, (raw, tag)) in [
                ("42  42  42  42  42  42  42  42", "KREDITKARTE"),
                ("55  55  55  55  55  55  44  44", "KREDITKARTE"),
                ("0  30  55  51  92", "TELEFON"),
                ("12  37  0  1  0  1  80", "SVNR_AT"),
            ]
            .iter()
            .enumerate()
            {
                let text = format!("{prefix}{label}:   {raw}");
                for hint in HINTS {
                    m.check(
                        &format!("arbitrary-columns/{i}/{j}/{k}"),
                        Gate::ALL[(i + j + k) % 5],
                        hint,
                        &text,
                        &[(tag, raw)],
                    );
                }
            }
        }
    }
    m.finish("Personal identifiers split into narrow columns");
}

// Every placement of a separator in a synthetic, checksum-valid SVNR.
// A source-shaped label or uncommon grouping cannot change the checksum.
#[test]
fn plausible_svnr_is_independent_of_group_width() {
    let mut m = Matrix::new();
    for (i, delimiter) in [" ", "  ", "\t", "\u{a0}", "\u{202f}", "\u{2009}", "-"]
        .iter()
        .enumerate()
    {
        for mask in 0..512 {
            let mut value = String::new();
            for (p, digit) in "1237010180".chars().enumerate() {
                if p > 0 && (1 << (p - 1)) & mask != 0 {
                    value.push_str(delimiter);
                }
                value.push(digit);
            }
            let prefix = ["// SVNR ", "offset:    ", "nummer = ", "let id = \""][mask % 4];
            let line = format!("{prefix}{value}");
            m.check(
                &format!("svnr-split/{i}/{mask}"),
                Gate::ALL[mask % 5],
                HINTS[(mask + i) % 4],
                &line,
                &[("SVNR_AT", &value)],
            );
        }
    }
    m.finish("SVNR grouping");
}
