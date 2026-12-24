//! Synthetic person, company and address fields across code, data and prose.
use super::*;

#[test]
fn code_comments_strings_and_docs_protect_contextual_pii() {
    let mut m = Matrix::new();
    for (i, (tag, value)) in [
        ("PERSON", "Dr. Hannah Bergmann"),
        ("PERSON", "Claudia Silberberger"),
        ("PERSON", "Dr. Florian Zimmermann"),
        ("PERSON", "Sabine Richter"),
        ("KUNDE", "Musterwerk Software GmbH"),
        ("KUNDE", "Kronenberg Maschinenbau AG"),
        ("KUNDE", "Nordstern Medizintechnik GmbH"),
        ("ADRESSE", "Friedrichstraße 114a, 10117 Berlin"),
        ("ADRESSE", "Seestrasse 89b, 8002 Zürich"),
        ("ADRESSE", "221B Baker Street, London"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("// ", ""),
            ("/* ", " */"),
            ("# ", "\n"),
            ("/// ", "\r\n"),
            ("let s = \"", "\";"),
            ("let s = r#\"", "\"#;"),
            ("const s = `", "`;"),
            ("s = '''", "'''"),
            ("x = '", "'"),
            ("{\"value\":\"", "\"}"),
            ("```rust\n// ", "\n```"),
            ("\n// 🧪 ", "\n"),
            ("crate::kind::TOKEN => Ok(\"", "\"),"),
            ("// This is for ", "."),
        ]
        .iter()
        .enumerate()
        {
            let text = format!("{before}{value}{after}");
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("ner/{tag}/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &text,
                    &[(tag, value)],
                );
            }
        }
    }
    m.finish("Contextual PII in comments and literals");
}

#[test]
fn technical_documentation_is_not_a_person_company_or_street() {
    // Synthetic manual headings, feature names, type signatures and prose.
    let mut m = Matrix::new();
    let samples = [
        "This is a simple example.",
        "This is generally safe.",
        "That is the default.",
        "The owner is responsible for closing the file.",
        "The server starts here.",
        "It is normal to return an error.",
        "A function takes an argument.",
        "The request is processed asynchronously.",
        "When the Drain is created, it starts empty.",
        "See the following example.",
        "This function returns a reference.",
        "If the condition is true, the request will fail.",
        "This code is valid.",
        "An IPv4 address in dotted-decimal notation.",
        "An IPv6 address enclosed in brackets.",
        "The 0-index of this element is 1, so we add two bytes.",
        "The buffer contains 42 bytes.",
        "T1, T2, T3, T4",
        "T1, .., Tn, impl IntoResponse",
        "u8, o2: u8, o3: u8, o4: u8",
        "0x1, 0x2, 0x3, 0x4",
        "b'!', 0, b'#', b'$', b'%', b'&', b'\\''",
        "String, u32, usize, bool",
        "Page 1 of 22",
        "Step 1: Setup",
        "Version 2",
        "Dieser Code gibt einen Fehler zurück.",
        "Dieses Beispiel zeigt die Verwendung.",
        "Die Funktion erwartet einen Wert.",
        "Das Ergebnis ist leer.",
        "Gültige Werte werden in der Konfiguration gesetzt.",
        "Bitte diese Datei nicht bearbeiten.",
        "Unix Domain Socket",
        "Windows Named Pipe",
        "Domain Socket",
        "HTTP Request",
        "Content Type",
        "Response Body",
        "Request Header",
        "User Agent",
        "First Name",
        "Last Name",
        "File Name",
        "Error Handling",
        "Error Message",
        "Connection Reset",
        "Internal Server Error",
        "Bad Request",
        "Not Found",
        "Access Denied",
        "Command Line Interface",
        "Read Only",
        "Hello World",
        "Quick Start",
        "Getting Started",
        "Release Notes",
        "Unit Tests",
        "Binary Search Tree",
        "Public Key",
        "Private Key",
        "Access Token",
        "Client Secret",
        "JSON Web Token",
        "Personal Access Token",
        "Environment Variables",
        "Local Storage",
        "Visual Studio Code",
        "Amazon Web Services",
        "Google Cloud",
        "GitHub Actions",
        "OpenAI Codex",
        "User Profile",
        "String Literal",
        "Code Block",
        "System Prompt",
        "Tool Result",
        "Build failed with exit code 1.",
        "Requests with no body return status 204.",
    ];
    for (i, sample) in samples.iter().enumerate() {
        for (j, (before, after)) in [
            ("", ""),
            ("// ", "\r\n"),
            ("/// ", "\n"),
            ("let s = \"", "\";"),
            ("\x60\x60\x60rust\n// ", "\n\x60\x60\x60"),
            ("#", ""),
            ("const text = `", "`;"),
            ("/* ", " */"),
        ]
        .into_iter()
        .enumerate()
        {
            let code = format!("{before}{sample}{after}");
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("technical/{i}/{j}"),
                    Gate::ALL[j % 5],
                    hint,
                    &code,
                    &[],
                );
            }
        }
    }
    m.finish("Technical prose, literals and headings");
}

#[test]
fn labeled_names_and_addresses_survive_code_syntax_and_unseen_neighbors() {
    let mut m = Matrix::new();
    for (i, (tag, label, value)) in [
        ("PERSON", "Kontakt", "Dr. Hannah Bergmann"),
        ("PERSON", "Kontakt", "Nela Finkenwald"),
        ("PERSON", "Contact", "Delia Thornwick"),
        ("PERSON", "Ansprechpartnerin", "Mira Vogelsang"),
        ("PERSON", "Kontakt", "Prof. Dr. Maximilian von Hohenstein"),
        ("PERSON", "Contact", "David O'Connor"),
        ("PERSON", "Ansprechpartner", "Johannes Krämer"),
        ("PERSON", "Kontakt", "Lea Hoffmann"),
        ("PERSON", "Contact", "Sarah Jenkins"),
        ("PERSON", "Name", "Emilia Morgenfeld"),
        ("PERSON", "Kontakt", "Lisa-Marie Wiesengrün"),
        ("KUNDE", "Kunde", "Alpenblick Logistik AG"),
        ("KUNDE", "Customer", "Northbridge BioLabs Inc."),
        ("KUNDE", "Customer", "Pinegrove Dynamics Ltd."),
        ("KUNDE", "Firma", "Flussfeder Medien GmbH"),
        ("KUNDE", "Firma", "Sonnenquell Robotik GmbH"),
        ("KUNDE", "Kunde", "Elbtal Logistik GmbH & Co. KG"),
        ("KUNDE", "Firma", "Rheinland Steuerberatung PartG"),
        ("ADRESSE", "Adresse", "Kärntner Ring 12, 1010 Wien"),
        ("ADRESSE", "Adresse", "Hauptplatz 18, 80331 München"),
        ("ADRESSE", "Adresse", "Bahnhofstrasse 42, 8001 Zürich"),
        ("ADRESSE", "Adresse", "Kurfürstendamm 215, 10719 Berlin"),
        ("ADRESSE", "Address", "10 Example Street"),
        ("ADRESSE", "Address", "221B Baker Street, London"),
        ("ADRESSE", "Adresse", "Friedrichstraße 114a"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("// ", ""),
            ("/// ", "\r\n"),
            ("# ", "\n"),
            ("/* ", " */"),
            ("let note = r##\"", "\"##;"),
            ("let note = \"", "\";"),
            ("const note = `", "`;"),
            ("s = '''", "'''"),
            ("{\"note\":\"", "\"}"),
            ("\x60\x60\x60rust\n// ", "\n\x60\x60\x60"),
            ("~~~python\n# ", "\n~~~"),
            ("// This is an example. ", "."),
            ("//🧪 ", " 🧪"),
            ("fn new(i: u8, j: u8) {} // ", ""),
            ("let token = env!(\"TOKEN\"); // ", "\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let text = format!("{before}{label}: {value}{after}");
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("labeled/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &text,
                    &[(tag, value)],
                );
            }
        }
    }
    m.finish("Labeled personal data in code");
}

#[test]
fn short_street_addresses_in_literals_keep_the_house_number() {
    let mut m = Matrix::new();
    for (i, value) in [
        "10 Example Street",
        "42 Fictional Road",
        "21B Example Lane",
        "Musterstraße 42",
        "Wiesenweg 17a",
        "Seestrasse 89b",
    ]
    .iter()
    .enumerate()
    {
        for (j, text) in [
            format!("street: \"{value}\".to_owned(),"),
            format!("// {value}"),
            format!("address = \"{value}\""),
            format!("/// Address: {value}"),
        ]
        .iter()
        .enumerate()
        {
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("short-address/{i}/{j}"),
                    Gate::ToolResult,
                    hint,
                    text,
                    &[("ADRESSE", value)],
                );
            }
        }
    }
    m.finish("Short street addresses");
}

#[test]
fn legal_forms_and_titles_survive_adjacent_punctuation() {
    let mut m = Matrix::new();
    for (i, (kind, word)) in [
        ("PERSON", "Dr. Hannah Bergmann"),
        ("PERSON", "Prof. Dr. Maximilian von Hohenstein"),
        ("PERSON", "David O'Connor"),
        ("PERSON", "Lisa-Marie Wiesengrün"),
        ("KUNDE", "Iberica Soluciones S.L."),
        ("KUNDE", "Musterwerk Software GmbH"),
        ("KUNDE", "Pinegrove Dynamics Ltd."),
        ("KUNDE", "Northbridge BioLabs Inc."),
        ("KUNDE", "Elbtal Logistik GmbH & Co. KG"),
        ("KUNDE", "Flussfeder Medien AG"),
        ("KUNDE", "Lindenwerk Handel e.K."),
        ("KUNDE", "Sonnenquell Robotik UG"),
    ]
    .into_iter()
    .enumerate()
    {
        let label = if kind == "PERSON" { "Kontakt" } else { "Firma" };
        for (j, text) in [
            format!("// {label}: {word}"),
            format!("/* {label}: {word} */"),
            format!("let field = \"{label}: {word}\";"),
            format!("/// {label}: {word}"),
            format!("// {label}: {word}\r\nlet token = env!(\"TOKEN\");"),
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("forms/{i}/{j}"),
                    Gate::ALL[j],
                    hint,
                    text,
                    &[(kind, word)],
                );
            }
        }
    }
    m.finish("Personal titles and legal forms");
}

#[test]
fn salutation_stays_outside_names_and_technical_counts_are_not_addresses() {
    let mut m = Matrix::new();
    for (i, (label, salutation, value)) in [
        ("Fachlicher Kontakt", "Frau", "Claudia Silberberger"),
        ("Ansprechpartner", "Herr", "Johannes Krämer"),
        ("Kontakt", "Herrn", "Dr. Hannah Bergmann"),
        ("Contact", "Ms.", "Sarah Jenkins"),
        ("Contact", "Mr.", "David O'Connor"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, (before, after)) in [("", ""), ("// ", ""), ("/* ", " */"), ("let s = \"", "\";")]
            .iter()
            .enumerate()
        {
            let code = format!("{before}{label}: {salutation} {value}{after}");
            for hint in [
                ContentHint::Unknown,
                ContentHint::Prose,
                ContentHint::Structured,
            ] {
                m.check(
                    &format!("salutation/{i}/{j}"),
                    Gate::ALL[i],
                    hint,
                    &code,
                    &[("PERSON", value)],
                );
            }
        }
    }
    for (i, word) in [
        "String",
        "Buffering",
        "Rendering",
        "Monitoring",
        "Engineering",
        "Networking",
        "Spring",
        "Firing",
        "Error",
        "Response",
        "Version",
        "Test",
        "Status",
        "Chapter",
        "Recipe",
        "IDE",
        "UTF",
        "API",
        "HTTP",
        "IPv6",
        "Table",
        "Page",
        "Part",
        "Build",
        "Phase",
        "Type",
        "Example",
        "Field",
        "Mode",
        "Section",
        "Issue",
        "RFC",
        "Request",
        "Array",
        "Ring",
        "Line",
        "Step",
        "Byte",
        "Length",
        "Size",
        "Port",
        "Code",
        "Argument",
        "Result",
        "Output",
        "Column",
        "Header",
        "Token",
        "Key",
        "Error Code",
        "Return Value",
        "Übung",
        "Seite",
        "Fehler",
    ]
    .iter()
    .enumerate()
    {
        for (j, n) in ["1", "42", "404", "1000", "12345"].iter().enumerate() {
            for (k, text) in [
                format!("{word} {n}"),
                format!("// {word} {n}"),
                format!("let msg = \"{word} {n}\";"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("tech-number/{i}/{j}/{k}"),
                    Gate::ALL[j],
                    ContentHint::Unknown,
                    text,
                    &[],
                );
            }
        }
    }
    m.finish("Salutations, labels and technical counts");
}

#[test]
fn short_address_forms_are_distinct_from_version_and_error_numbers() {
    // Compositional holdout. All stems and house numbers are synthetic.
    let mut m = Matrix::new();
    let mut addresses = vec![];
    for stem in [
        "Lilac",
        "Brightlake",
        "Maplewood",
        "Skyhaven",
        "Greenford",
        "Westbrook",
    ] {
        for suffix in [
            "Street",
            "Road",
            "Lane",
            "Avenue",
            "Drive",
            "Boulevard",
            "Place",
            "Square",
            "Way",
        ] {
            addresses.push(format!("17 {stem} {suffix}"));
        }
    }
    for stem in ["Morgen", "Tannen", "Himmel", "Licht", "Wiesen", "Brücken"] {
        for suffix in [
            "straße", "strasse", "platz", "gasse", "weg", "allee", "damm", "ufer",
        ] {
            addresses.push(format!("{stem}{suffix} 27b"));
        }
    }
    for (i, address) in addresses.iter().enumerate() {
        for (j, text) in [
            format!("// {address}"),
            format!("address = \"{address}\""),
            format!("/// Address: {address}"),
            format!("class Item {{ let value = \"{address}\"; }}"),
        ]
        .iter()
        .enumerate()
        {
            m.check(
                &format!("address/{i}/{j}"),
                Gate::ALL[i % 5],
                HINTS[j],
                text,
                &[("ADRESSE", address)],
            );
        }
    }
    m.finish("Composed street addresses");
}

#[test]
fn ordinary_identifiers_and_documentation_keep_their_bytes() {
    let mut m = Matrix::new();
    for (i, word) in [
        "String", "File", "System", "Buffer", "Network", "Access", "Local", "Request", "Response",
        "Memory", "Service", "Default", "Client", "Server", "Error", "Input", "Output", "Timeout",
        "Process", "Current", "Database", "Record", "Session",
    ]
    .iter()
    .enumerate()
    {
        for (j, other) in [
            "Name",
            "Value",
            "Handler",
            "Length",
            "Size",
            "Code",
            "Message",
            "Configuration",
            "Type",
            "Options",
            "Status",
            "Index",
            "Version",
            "Limit",
            "Format",
            "Cache",
            "Error",
            "Path",
        ]
        .iter()
        .enumerate()
        {
            let label = format!("{word} {other}");
            for (p, text) in [
                format!("// {label}"),
                format!("const label = \"{label}\";"),
                format!("/// {label} is returned by default."),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("heading/{i}/{j}/{p}"),
                    Gate::ALL[i % 5],
                    HINTS[(j + p) % 4],
                    text,
                    &[],
                );
            }
        }
    }
    m.finish("Composed software terms");
}

#[test]
fn synthetic_new_contacts_and_companies_survive_source_wrappers() {
    let mut m = Matrix::new();
    for (i, first) in [
        "Lena", "Mia", "Leon", "Rosa", "Emil", "Ella", "Tobias", "Lukas",
    ]
    .iter()
    .enumerate()
    {
        for (j, last) in [
            "Sommerfeld",
            "Lichtwald",
            "Bergmann",
            "Winterbach",
            "Falkner",
            "Kirschbaum",
            "Steinbach",
            "Wiesenberg",
        ]
        .iter()
        .enumerate()
        {
            let name = format!("{first} {last}");
            let company = format!(
                "{last} {} {}",
                [
                    "Bau",
                    "Logistik",
                    "Maschinenbau",
                    "Medien",
                    "Consulting",
                    "Systems",
                    "Software",
                    "Technik"
                ][i],
                ["GmbH", "AG", "KG", "UG"][j % 4]
            );
            for (k, (before, after)) in [
                ("// ", ""),
                ("/// ", "\n"),
                ("let name = \"", "\";"),
                ("const value = `", "`;"),
                ("/* ", " */"),
            ]
            .into_iter()
            .enumerate()
            {
                for (p, (tag, label, value)) in
                    [("PERSON", "Kontakt", &name), ("KUNDE", "Firma", &company)]
                        .into_iter()
                        .enumerate()
                {
                    let text = format!("{before}{label}: {value}{after}");
                    m.check(
                        &format!("composed/{i}/{j}/{k}/{p}"),
                        Gate::ALL[k],
                        HINTS[(i + j + k) % 4],
                        &text,
                        &[(tag, value)],
                    );
                }
            }
        }
    }
    m.finish("Composed contacts and legal entities");
}

#[test]
fn technical_headings_units_and_date_headers_stay_readable() {
    // All headers, code fragments and contrasts are synthetic fixtures.
    let mut m = Matrix::new();
    let mut examples: Vec<String> = [
        "Thread A",
        "Thread B",
        "Thread T",
        "Thread X",
        "Appendix A",
        "Appendix B",
        "Appendix F",
        "Figure A",
        "Table B",
        "Section C",
        "RFC 1234 Appendix A",
        "MIT License",
        "MIT License (MIT)",
        "Apache License",
        "Open Source",
        "File System",
        "File Systems",
        "Token Handler",
        "Event Handler",
        "File Size",
        "Status Code",
        "Proxy Address",
        "Request Body",
        "Content Length",
        "First Name",
        "Last Name",
        "User Name",
        "Error Handler",
        "New File",
        "Name: File Handler",
        "Name: Server Limit",
        "Name: Default Value",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for x in ["1", "16", "64", "123", "1024", "4096"] {
        for unit in [
            "KiB",
            "MiB",
            "GiB",
            "TiB",
            "KB",
            "MB",
            "Bytes",
            "Milliseconds",
            "Seconds",
        ] {
            examples.push(format!("{x} {unit}"));
        }
    }
    for (day, month) in [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .enumerate()
    {
        let weekday = ["Sun", "Wed", "Tue", "Sat", "Fri", "Mon", "Thu"][day % 7];
        examples.push(format!(
            "{weekday}, {:02} {month} 1994 08:49:37 GMT",
            day + 1
        ));
        examples.push(format!("Date: {weekday}, 06 {month} 1994 08:49:37 GMT"));
    }
    for (i, label) in examples.iter().enumerate() {
        for (j, text) in [
            format!("// {label}"),
            format!("const s = \"{label}\";"),
            format!("/// {label} can be used."),
            format!("b\"{label}\\r\\n\""),
        ]
        .iter()
        .enumerate()
        {
            m.check(
                &format!("technical-forms/{i}/{j}"),
                Gate::ALL[i % 5],
                HINTS[(j + i) % 4],
                text,
                &[],
            );
        }
    }
    m.finish("Technical labels, units and HTTP dates");
}

#[test]
fn specific_structured_contacts_remain_protected_next_to_technical_words() {
    let mut m = Matrix::new();
    for (i, (kind, field, value)) in [
        ("PERSON", "Kontakt: ", "Emil Steinbach"),
        ("PERSON", "Contact: ", "Lena Handler"),
        ("PERSON", "Ansprechpartner: ", "Tom Server"),
        ("PERSON", "Name: ", "Mara Winter"),
        ("PERSON", "", "Dr. Lena Handler"),
        ("PERSON", "Frau ", "Mia Bergmann"),
        ("KUNDE", "", "File Systems GmbH"),
        ("KUNDE", "Company: ", "Server Software Inc."),
        ("KUNDE", "Firma: ", "File Handler AG"),
        ("ADRESSE", "", "42 Fictional Road"),
        ("ADRESSE", "", "Himmelallee 27b"),
        ("ADRESSE", "", "64 Anchor Street"),
        ("ADRESSE", "", "17 Thread Lane"),
        ("ADRESSE", "", "6 May Street"),
        ("ADRESSE", "", "17 Data Avenue"),
        ("ADRESSE", "", "Speicherweg 42"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, (before, after)) in [
            ("//", ""),
            ("///", ""),
            ("/*", "*/"),
            ("#", ""),
            ("let name = \"", "\";"),
            ("// ", ""),
            ("const value = '", "';"),
            ("/// `", "`"),
            ("let s = r#\"", "\"#;"),
        ]
        .into_iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("specific-contacts/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &format!("{before}{field}{value}{after}"),
                    &[(kind, value)],
                );
            }
        }
    }
    m.finish("Labeled fields and short contacts near technical terms");
}

#[test]
fn isolated_fields_use_the_same_policy_even_when_the_hint_is_wrong() {
    // Synthetic structured and single-line tool results can arrive under any hint.
    let mut m = Matrix::new();
    for (i, (tag, field, value)) in [
        ("PERSON", "Kontakt", "Emil Steinbach"),
        ("PERSON", "Contact", "Mara Winter"),
        ("PERSON", "Ansprechpartner", "Emil Steinbach"),
        ("PERSON", "name", "Mira Felsenstein"),
        ("KUNDE", "Firma", "File Systems GmbH"),
        ("ADRESSE", "Address", "42 Fictional Road"),
        ("ADRESSE", "Adresse", "Himmelallee 27b"),
    ]
    .into_iter()
    .enumerate()
    {
        for (j, text) in [
            format!("{field}: {value}"),
            format!("{field}:{value}"),
            format!("  {field}: {value}\n"),
            format!("{{\"{field}\":\"{value}\"}}"),
            format!("{{ \"{field}\" : \"{value}\" }}"),
            format!("// {field}: \"{value}\""),
            format!("const {field} = \"{value}\";"),
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("isolated/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    text,
                    &[(tag, value)],
                );
            }
        }
    }
    m.finish("Contacts across data and code boundaries");
}

#[test]
fn structured_field_recovery_honors_allowlist_placeholders_and_stricter_settings() {
    use localshield_core::Confidence;
    use localshield_detector::NerConfig;
    let enabled =
        Stage2NerDetector::new(NerConfig::default().with_tech_allowlist_term("Emil Steinbach"))
            .unwrap();
    let strict = Stage2NerDetector::new(
        NerConfig::default()
            .with_min_code_confidence(Confidence::CERTAIN)
            .with_min_confidence(Confidence::CERTAIN),
    )
    .unwrap();
    for hint in HINTS {
        for (i, (detector, text)) in [
            (&enabled, "// Kontakt: Emil Steinbach"),
            (&enabled, "// Kontakt: <PERSON_42>"),
            (&enabled, "const address = \"<ADRESSE_13>\";"),
            (&strict, "/// Kontakt: Emil Steinbach"),
            (&strict, "/// Address: 42 Fictional Road"),
        ]
        .into_iter()
        .enumerate()
        {
            let findings = detector
                .detect(&ScanInput::new(text, Gate::ToolResult).with_hint(hint))
                .unwrap();
            assert!(findings.is_empty(), "config/{} {hint:?}", i);
        }
    }
}

#[test]
fn greetings_dates_technical_names_and_titles_are_not_personal_data() {
    let mut m = Matrix::new();
    let phrases = [
        "Hallo Welt",
        "Hello World",
        "Hello World!",
        "Hallo Welt!",
        "Good Morning",
        "Domain Names",
        "Domain Name",
        "Domain Name System",
        "The MIT License",
        "The Apache License",
        "The Winds",
        "The Rust Team",
        "Command Line",
        "System Settings",
        "System Preferences",
        "My Project",
        "New Project",
        "Example Project",
        "Example Application",
        "Test Project",
        "Demo App",
        "Syntax Highlighting",
        "Software Development",
        "File Handler",
        "File Manager",
        "DNS Server",
        "Language Server",
        "Database Server",
        "Primary Key",
        "Foreign Key",
        "Secret Key",
        "Access Key",
        "Public Key",
        "Private Key",
        "Session Token",
        "Client Secret",
        "Access Token",
        "Error Handling",
        "Account Settings",
        "General Settings",
        "Data Source",
        "Service Provider",
        "Network Interface",
        "State Machine",
        "Test Suite",
        "Unit Tests",
        "Release Notes",
        "Build Status",
        "Project Name",
        "Source Code",
        "Version Control",
        "System Information",
        "Local Storage",
        "Developer Tools",
        "Project Settings",
        "Benutzer Name",
        "Neue Datei",
        "Meine Anwendung",
        "Erste Schritte",
        "Bad Request",
        "Internal Server Error",
        "Not Found",
        "See Other",
        "Service Unavailable",
        "Unauthorized Access",
        "Method Not Allowed",
        "Forbidden Access",
        "No Content",
        "Temporary Redirect",
        "Permanent Redirect",
        "Request Timeout",
        "String Literal",
        "Configuration File",
        "Error Message",
        "Header Value",
        "Connection Reset",
        "Test Case",
        "Tool Result",
        "System Prompt",
    ];
    for (i, word) in phrases.iter().enumerate() {
        for (j, text) in [
            format!("// {word}"),
            format!("let heading = \"{word}\";"),
            format!("assert_eq!(out, \"{word}\");"),
            format!("/// ## {word}"),
            format!("{{\"name\":\"{word}\"}}"),
            format!("Name: {word}"),
            format!("const name = '{word}';"),
        ]
        .iter()
        .enumerate()
        {
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("ui/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    text,
                    &[],
                );
            }
        }
    }
    m.finish("Localized greetings, UI names and documentation");
}

#[test]
fn day_month_year_and_result_tuple_fragments_are_not_addresses() {
    let mut m = Matrix::new();
    for (i, month) in [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ]
    .iter()
    .enumerate()
    {
        for (j, n) in [1, 9, 13, 28].into_iter().enumerate() {
            for (p, snippet) in [
                format!("let parsed = parse_date(\"{month} {n}, 2018\");"),
                format!("// Updated {month} {n}, 2024."),
                format!("// {n} {month} 1998"),
                format!("let label = \"{n} {month} 2025\";"),
                format!("assert_eq!(map.insert_full({n}, '*', ()), ({n}, None));"),
                format!("assert_eq!(map.insert_full({n}, 'x', ()), ({n}, Some(item)));"),
            ]
            .iter()
            .enumerate()
            {
                for hint in [ContentHint::Unknown, ContentHint::Code] {
                    m.check(
                        &format!("calendar/{i}/{j}/{p}"),
                        Gate::ALL[(i + p) % 5],
                        hint,
                        snippet,
                        &[],
                    );
                }
            }
        }
    }
    m.finish("Calendar and tuple syntax");
}

#[test]
fn genuine_contact_fields_with_technical_surnames_and_name_particles_are_preserved() {
    let mut m = Matrix::new();
    for (i, name) in [
        "Nela Handler",
        "Theo Server",
        "Tina Winter",
        "Hannah March",
        "Johanna Sommer",
        "Claudia Richter",
        "Amelie Miller",
        "Anne-Marie Bauer",
        "Vera O’Neill",
        "Erik O'Connell",
        "Mila McDonald",
        "Anna MacArthur",
        "Leona van der Eiche",
        "Lea von Tannenberg",
        "Linda de la Fuente",
        "Elias du Pont",
        "Aria da Silva",
        "Jia Wei",
        "Séan Noël",
        "Márta Árvai",
        "Maja Müller",
        "Cécile Grüber",
    ]
    .iter()
    .enumerate()
    {
        for (j, text) in [
            format!("// Kontakt: {name}"),
            format!("let author = \"Contact: {name}\";"),
            format!("{{\"name\":\"{name}\"}}"),
            format!("{{\"fullName\":\"{name}\"}}"),
            format!("{{\"full_name\":\"{name}\"}}"),
            format!("Ansprechpartnerin: {name}"),
            format!("/* Contact: {name} */"),
        ]
        .iter()
        .enumerate()
        {
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("human/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    text,
                    &[("PERSON", name)],
                );
            }
        }
    }
    m.finish("Contact names and surname particles");
}

#[test]
fn strongly_labeled_uppercase_contacts_are_distinct_from_uppercase_technical_labels() {
    let mut m = Matrix::new();
    for (i, label) in [
        "Kontakt",
        "Contact",
        "Ansprechpartner",
        "Ansprechpartnerin",
        "fullName",
        "full_name",
    ]
    .iter()
    .enumerate()
    {
        for (j, val) in [
            "NELA FINKENWALD",
            "EMILIA MORGENFELD",
            "INGA MÜLLER",
            "HELENA VON AUEN",
            "LEA HOFFMANN",
            "ANNA-MARIE BEISPIEL",
        ]
        .iter()
        .enumerate()
        {
            for (p, text) in [
                format!("// {label}: {val}"),
                format!("let note = \"{label}: {val}\";"),
                format!("{{\"{label}\":\"{val}\"}}"),
                format!("/// {label}: {val}"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("upper/{i}/{j}/{p}"),
                    Gate::ALL[(i + j) % 5],
                    HINTS[p],
                    text,
                    &[("PERSON", val)],
                );
            }
        }
        for (j, word) in [
            "HTTP REQUEST",
            "API KEY",
            "UTF DEBUG",
            "JSON WEB TOKEN",
            "USER PROFILE",
            "SYSTEM SETTINGS",
            "LOCAL STORAGE",
            "USER NAME",
            "ACCESS TOKEN",
            "CLI OUTPUT",
            "ERROR MESSAGE",
            "FILE NAME",
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                let text = format!("// {label}: {word}");
                m.check(
                    &format!("upper-code/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    &text,
                    &[],
                );
            }
        }
    }
    m.finish("Uppercase contacts and technical labels");
}

#[test]
fn unambiguous_long_address_fields_include_house_number_postcode_and_town() {
    let mut m = Matrix::new();
    for (i, value) in [
        "Sommerweg 8a, 12345 Neustadt",
        "Waldstraße 32, 54321 Musterstadt",
        "Erlenallee 5, 8000 Beispielstadt",
        "Beispielgasse 31, 1234 Musterdorf",
        "Neuer Platz 13, 2345 Musterdorf",
        "Fichtenplatz 9, 12345 Bad Neustadt",
        "Wiesenweg 17a, 34567 Grünbach",
        "Nordstrasse 100, 8001 Zürich",
        "Lindenstraße 78, 12345 Berlin",
        "Kärntner Ring 12, 1010 Wien",
    ]
    .iter()
    .enumerate()
    {
        for (j, text) in [
            format!("// Adresse: {value}"),
            format!("/// Anschrift: {value}"),
            format!("let note = \"{value}\";"),
            format!("{{\"address\":\"{value}\"}}"),
            format!("let note = \"Adresse: {value}\";"),
            format!("/* {value} */"),
        ]
        .iter()
        .enumerate()
        {
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("full-address/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    text,
                    &[("ADRESSE", value)],
                );
            }
        }
    }
    m.finish("Long street fields and postcodes");
}

#[test]
fn technical_acronyms_in_comments_documentation_and_ui_strings_are_not_names() {
    let mut m = Matrix::new();
    let mut headings = vec![
        "SWAR: SIMD Within A Register".to_string(),
        "Anarchist URL".into(),
        "REST API".into(),
        "HTTP Status Code".into(),
        "HTTP Method".into(),
        "HTTP Version".into(),
        "HTTP Headers".into(),
        "Request ID".into(),
        "Client ID".into(),
        "Public API".into(),
        "Private API".into(),
        "User ID".into(),
        "Service ID".into(),
        "OAuth Token".into(),
        "DNS Lookup".into(),
        "Connection ID".into(),
        "File IO".into(),
        "UTF Encoding".into(),
        "API Endpoint".into(),
        "API Reference".into(),
    ];
    for head in [
        "Base",
        "Relative",
        "Absolute",
        "Request",
        "Response",
        "Canonical",
        "Root",
        "Callback",
        "Redirect",
        "Target",
        "Original",
        "Source",
        "Service",
        "Server",
        "Document",
        "Default",
        "Origin",
        "Proxy",
        "Invalid",
        "Encoded",
        "External",
        "Public",
    ] {
        for tail in ["URL", "URI"] {
            headings.push(format!("{head} {tail}"));
        }
    }
    for (i, title) in headings.iter().enumerate() {
        for (j, text) in [
            format!("# {title}"),
            format!("// {title}"),
            format!("/// {title}"),
            format!("let heading = \"{title}\";"),
            format!("const name = '{title}';"),
            format!(r#"{{"name":"{title}"}}"#),
            format!("Name: {title}"),
        ]
        .iter()
        .enumerate()
        {
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(
                    &format!("acronym/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    text,
                    &[],
                );
            }
        }
        let name = "Lina Winter";
        let gate = Gate::ALL[i % 5];
        let text = format!("// {title}\nlet kontakt = \"{name}\";\n// {EMAIL}");
        m.check(
            &format!("acronym-contact/{i}"),
            gate,
            HINTS[i % 4],
            &text,
            &[("PERSON", name), ("EMAIL", EMAIL)],
        );
    }
    m.finish("Technical acronyms with personal neighbors");
}

#[test]
fn option_result_tuples_in_rustdoc_do_not_turn_indices_into_house_numbers() {
    let mut m = Matrix::new();
    for (i, n) in [0, 1, 7, 10, 12, 16, 23, 27, 42, 63, 789, 12345]
        .into_iter()
        .enumerate()
    {
        for (j, var) in ["None", "Some(())", "Ok(())", "Err(())", "false", "true"]
            .into_iter()
            .enumerate()
        {
            let code = format!("assert_eq!(map.insert_before({n}, '*', ()), ({n}, {var}));");
            for (p, snippet) in [
                format!("/// {code}"),
                format!("    /// {code}"),
                format!("//! {code}"),
                format!("```rust\n{code}\n```"),
                format!("    /// ```\n    /// let map = values();\n    /// {code}\n    /// ```"),
                format!("/// before\n/// {code}\n/// after"),
                format!(
                    "/// The new key goes here.\n/// {code}\n/// assert_eq!(map.get(0), Some({n}));"
                ),
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[(i + j + p) % 5];
                m.check(
                    &format!("option-tuple/{i}/{j}/{p}"),
                    gate,
                    HINTS[(i + p) % 4],
                    snippet,
                    &[],
                );
                let address = "Wiesenweg 17a";
                let data = format!("{snippet}\n// Adresse: {address}");
                m.check(
                    &format!("tuple-neighbor/{i}/{j}/{p}"),
                    gate,
                    HINTS[(j + p) % 4],
                    &data,
                    &[("ADRESSE", address)],
                );
            }
        }
    }
    m.finish("Option tuples next to street addresses");
}

#[test]
fn computer_science_terms_and_references_keep_nearby_real_fields() {
    let mut m = Matrix::new();
    for (i, label) in [
        "Datagram Sockets",
        "Stream Sockets",
        "Unix Sockets",
        "Socket Address",
        "Socket Options",
        "Socket Types",
        "Domain Sockets",
        "Network Protocol",
        "Base Rules",
        "Branch Nodes",
        "Leaf Nodes",
        "Parent Nodes",
        "Child Nodes",
        "Serial Bus",
        "Universal Serial Bus Definitions",
        "Universal Serial Bus",
        "Binary Search",
        "Linear Search",
        "Hash Map",
        "Hash Table",
        "Linked List",
        "Binary Tree",
        "Tree Nodes",
        "Priority Queue",
        "Command Line Arguments",
        "Key Value",
        "Key Pair",
        "Access Token",
        "Client Secret",
        "Private Key",
        "Bad URL",
        "Oh Noes!",
        "Hello World X",
        "A Adler-32 hash value.",
        "Maximum Ack Delay",
        "Requested Max Ack Delay in a frame is less than the minimum",
        "Journal, 17, 40-45.",
        "Proceedings, 12, 19-28.",
    ]
    .iter()
    .enumerate()
    {
        for (j, snippet) in [
            format!("// {label}"),
            format!("//! ## {label}"),
            format!("/// # Note: {label}"),
            format!("let heading = \"{label}\";"),
            format!("assert_eq!(text, \"{label}\");"),
        ]
        .iter()
        .enumerate()
        {
            let id = format!("doc-term/{i}/{j}");
            let gate = Gate::ALL[(i + j) % 5];
            for hint in [ContentHint::Unknown, ContentHint::Code] {
                m.check(&id, gate, hint, snippet, &[]);
            }
            let name = [
                "Theo Handler",
                "Anna Adler",
                "Lisa Winter",
                "Jana Baum",
                "Lea Sommer",
            ][j];
            let data = format!("{snippet}\n// Kontakt: {name}");
            m.check(
                &format!("doc-contact/{i}/{j}"),
                gate,
                HINTS[(i + j) % 4],
                &data,
                &[("PERSON", name)],
            );
        }
    }
    m.finish("Technical terms and references");
}

#[test]
fn technical_fragments_do_not_exempt_identical_names_in_other_fields() {
    let mut m = Matrix::new();
    for (i, name) in [
        "Max Ack",
        "A Adler",
        "Anna Adler",
        "Lena Winter",
        "Jana Baum",
    ]
    .iter()
    .enumerate()
    {
        for (j, label) in [
            "Max Ack Delay",
            "Maximum Ack Delay",
            "A Adler-32 value",
            "Hello World X",
        ]
        .iter()
        .enumerate()
        {
            for (p, snippet) in [
                format!("// {label}\n// Kontakt: {name}"),
                format!("let heading = \"{label}\";\nlet kontakt = \"{name}\";"),
                format!("const note = '{label}';\nconst contact = '{name}';"),
                format!("// {label}\n{{\"full_name\":\"{name}\"}}"),
            ]
            .iter()
            .enumerate()
            {
                let at = snippet.rfind(name).unwrap();
                m.check_from(
                    &format!("contextual-doc/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    HINTS[p],
                    snippet,
                    at,
                    &[("PERSON", name)],
                );
            }
        }
    }
    m.finish("Personal names that overlap terms");
}

#[test]
fn audit_and_report_headings_keep_technical_surnames_and_company_names_visible() {
    let mut m = Matrix::new();
    for (i, label) in [
        "Chain Head (SHA-256)",
        "Chain Head (SHA-512)",
        "Audit Log",
        "Audit Report",
        "Audit Trail",
        "Audit Summary",
        "Session ID",
        "Event ID",
        "Trace ID",
        "Span ID",
        "Log Level",
        "Log File",
        "Log Entry",
        "Hash Value",
        "Report Summary",
        "Event Count",
        "Request Count",
        "Total Count",
        "Total Requests",
        "Error Count",
        "Response Time",
        "Time Zone",
    ]
    .iter()
    .enumerate()
    {
        for (j, heading) in [
            format!("let _ = writeln!(out, \"- **{label}:** `{{head}}`\");"),
            format!("// {label}"),
            format!("let heading = \"{label}\";"),
            format!("## {label}\n"),
            format!("const title = '{label}';"),
        ]
        .iter()
        .enumerate()
        {
            let hint = HINTS[(i + j) % 4];
            m.check(
                &format!("audit-heading/{i}/{j}"),
                Gate::ALL[j],
                hint,
                heading,
                &[],
            );
            for (k, (field, tag, value)) in [
                ("Kontakt", "PERSON", "Anna Head"),
                ("Kontakt", "PERSON", "Lea Winter"),
                ("Firma", "KUNDE", "Chain Head GmbH"),
                ("Firma", "KUNDE", "Audit Log AG"),
            ]
            .iter()
            .enumerate()
            {
                let snippet = format!("{heading}\n// {field}: {value}");
                m.check_from(
                    &format!("audit-heading-contact/{i}/{j}/{k}"),
                    Gate::ALL[j],
                    hint,
                    &snippet,
                    heading.len(),
                    &[(tag, value)],
                );
            }
        }
    }
    m.finish("Audit headings and synthetic contacts");
}
