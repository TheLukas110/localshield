//! Synthetic contact details next to unrelated data in a single code region.
use super::*;

#[test]
fn each_labeled_value_in_a_mixed_comment_has_its_own_exact_span() {
    let mut m = Matrix::new();
    for (i, (field, tag, value)) in [
        ("Kontakt", "PERSON", "Mila McDonald"),
        ("full_name", "PERSON", "Emil Steinbach"),
        ("Contact", "PERSON", "Vera O’Neill"),
        ("Firma", "KUNDE", "File Handler AG"),
        ("Kunde", "KUNDE", "Sonnenquell Robotik GmbH"),
        ("Adresse", "ADRESSE", "Sommerweg 8a"),
        ("Anschrift", "ADRESSE", "Waldstraße 32, 54321 Musterstadt"),
        ("Address", "ADRESSE", "42 Fictional Road"),
    ]
    .iter()
    .enumerate()
    {
        for (j, sep) in ["; ", " | ", ", ", "\t", ";", " |  "].iter().enumerate() {
            for (p, (pre, post)) in [
                ("// ", ""),
                ("/// ", "\r\n"),
                ("# ", "\n"),
                ("/* ", " */"),
                ("let label = \"", "\";"),
                ("const info = `", "`;"),
            ]
            .iter()
            .enumerate()
            {
                let gate = Gate::ALL[(p + i) % 5];
                let hint = HINTS[(j + p + i) % 4];
                let data = format!("{field}: {value}");
                for (n, (body, expected)) in [
                    (
                        format!("{data}{sep}Mail: {EMAIL}"),
                        vec![(*tag, *value), ("EMAIL", EMAIL)],
                    ),
                    (
                        format!("Mail: {EMAIL}{sep}{data}"),
                        vec![("EMAIL", EMAIL), (*tag, *value)],
                    ),
                    (
                        format!("Role: dev{sep}{data}{sep}Team: dev"),
                        vec![(*tag, *value)],
                    ),
                    (
                        format!("{data}{sep}IBAN: {IBAN}"),
                        vec![(*tag, *value), ("IBAN", IBAN)],
                    ),
                    (
                        format!("{data}{sep}Source: File Handler"),
                        vec![(*tag, *value)],
                    ),
                ]
                .iter()
                .enumerate()
                {
                    let text = format!("{pre}{body}{post}");
                    m.check(
                        &format!("mixed-fields/{i}/{j}/{p}/{n}"),
                        gate,
                        hint,
                        &text,
                        expected,
                    );
                }
            }
        }
    }
    m.finish("Contacts and adjacent fields in a single comment or string");
}

#[test]
fn combining_diacritics_and_name_particles_keep_their_original_utf8_spelling() {
    let mut m = Matrix::new();
    for (i, name) in [
        "Maja Mu\u{308}ller",
        "Cecile Gru\u{308}ber",
        "Maja Müller",
        "Vale\u{301}rie Durand",
        "Ma\u{301}rta A\u{301}rvai",
        "Jose\u{301} dos Santos",
        "Lena von der Heide",
        "Amalia del Rio",
        "Lena van den Berg",
        "Luisa de la Fuente",
        "Jan da Costa",
        "Émile Duval",
        "Zoë O’Connell",
        "Ines D’Angelo",
        "Karl-Heinz Fu\u{308}rster",
    ]
    .iter()
    .enumerate()
    {
        for (j, text) in [
            format!("// Kontakt: {name}"),
            format!("/* Contact: {name} */"),
            format!("let full_name = \"{name}\";"),
            format!("{{\"fullName\":\"{name}\"}}"),
            format!("const note = `Kontakt: {name}`;"),
            format!("/// Ansprechpartnerin: {name}"),
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("unicode-contact/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    text,
                    &[("PERSON", name)],
                );
            }
        }
    }
    m.finish("Combining marks and name particles");
}

#[test]
fn street_abbreviations_and_house_number_suffixes_preserve_contact_data() {
    let mut m = Matrix::new();
    for (i, street) in [
        "Wiesenstr. 12",
        "Musterstr. 8a",
        "Erlenstr. 7, 12345 Lindenstadt",
        "Erlenweg 7-9",
        "Berggasse 11/3",
        "Hauptweg 17/2/3",
        "Bergstraße 12 A",
        "Fichtengasse 18 b",
        "Kleiner Platz 5a",
        "Fichtenring 53",
        "Waldstraße 1-3, 54321 Musterstadt",
        "Bachgasse 12/4, 1234 Musterdorf",
        "42 Example St.",
        "52 Fictional Ave.",
        "8 Example Rd.",
        "22 Synthetic Lane",
    ]
    .iter()
    .enumerate()
    {
        for (j, text) in [
            format!("// Adresse: {street}"),
            format!("/* Anschrift: {street} */"),
            format!("let address = \"{street}\";"),
            format!("{{\"address\":\"{street}\"}}"),
            format!("const note = `Address: {street}`;"),
            format!("/// Anschrift: {street}"),
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("street-variants/{i}/{j}"),
                    Gate::ALL[(i + j) % 5],
                    hint,
                    text,
                    &[("ADRESSE", street)],
                );
            }
        }
    }
    m.finish("Abbreviated street names, suffixes and house number ranges");
}

#[test]
fn multiple_labels_versions_and_abbreviations_are_not_personal_information() {
    let mut m = Matrix::new();
    for (i, line) in [
        "Mode: File Handler; Level: Debug",
        "Name: File Handler | Type: Data Source",
        "Mode: Project Settings, Type: String Literal",
        "Name: Session ID; Type: Request ID",
        "Log File; User Profile; Project Settings",
        "Role: dev\tSource: File Handler",
        "Last Name: User Name | First Name: File Name",
        "First Name | Last Name",
        "File Handler | Data Source",
        "Version: 1-3; Build: 3/7",
        "Error 12 A",
        "Version 1-3",
        "Page 1/3",
        "Server 4/8",
        "HTTP 4/5",
        "Rendering 12345",
        "Rendering 3",
        "String 1",
        "String 2 A",
        "Index 1/4",
        "str. 12",
        "Str. 42",
        "ErrorStr. 42",
        "Buffer 8 b",
        "42 Some Type",
        "Version 3.1",
        "let version = String::new();",
        "const value = 'api/v1';",
    ]
    .iter()
    .enumerate()
    {
        for (j, text) in [
            format!("// {line}"),
            format!("/// {line}"),
            format!("let label = \"{line}\";"),
            format!("/* {line} */"),
            format!("const title = `{line}`;"),
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("non-contact/{i}/{j}"),
                    Gate::ALL[j],
                    hint,
                    text,
                    &[],
                );
            }
        }
    }
    m.finish("Multiple labels and non-address counters");
}

#[test]
fn the_final_combining_mark_and_the_next_label_must_be_on_opposite_sides_of_the_span() {
    let mut m = Matrix::new();
    for (i, name) in [
        "Maja Andre\u{301}",
        "Lina Noe\u{308}",
        "Mila Rene\u{301}",
        "Elias Jose\u{301}",
    ]
    .iter()
    .enumerate()
    {
        for (j, text) in [
            format!("// Kontakt: {name}."),
            format!("/// Kontakt: {name}, Mail: optional"),
            format!("let full_name = \"{name}\";"),
            format!("{{\"contact\":\"{name}\"}}"),
            format!("/* Contact: {name} */"),
        ]
        .iter()
        .enumerate()
        {
            for hint in HINTS {
                m.check(
                    &format!("trailing-mark/{i}/{j}"),
                    Gate::ALL[j],
                    hint,
                    text,
                    &[("PERSON", name)],
                );
            }
        }
    }
    m.finish("Trailing combining marks and field boundaries");
}

#[test]
fn explicit_contact_context_still_yields_to_a_complete_legal_company_suffix() {
    let mut m = Matrix::new();
    for (i, key) in [
        "Kontakt",
        "Ansprechpartner",
        "full_name",
        "fullName",
        "Contact",
    ]
    .iter()
    .enumerate()
    {
        for (j, (tag, value)) in [
            ("PERSON", "Elias Jose\u{301}"),
            ("PERSON", "Elias José"),
            ("PERSON", "Anna Head"),
            ("PERSON", "Linda de la Fuente"),
            ("KUNDE", "Elias Jose\u{301} GmbH"),
            ("KUNDE", "Elias José AG"),
            ("KUNDE", "Anna Head KG"),
            ("KUNDE", "Kleiner Handel e.K."),
            ("KUNDE", "File Handler GmbH"),
            ("KUNDE", "Audit Log AG"),
        ]
        .iter()
        .enumerate()
        {
            for (p, snippet) in [
                format!("// {key}: {value}"),
                format!("/* {key}: {value} */"),
                format!("{{\"{key}\":\"{value}\"}}"),
                format!("let {key} = \"{value}\";"),
                format!("# {key}: {value}, Mail: optional"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("contact-types/{i}/{j}/{p}"),
                    Gate::ALL[i],
                    HINTS[(p + j) % 4],
                    snippet,
                    &[(tag, value)],
                );
            }
        }
    }
    m.finish("Organization suffixes and explicit contact fields");
}

#[test]
fn words_ending_in_ring_need_an_address_context_without_technical_counters() {
    let mut m = Matrix::new();
    for (i, word) in [
        "Fichtenring",
        "Sonnenring",
        "Ulmenring",
        "Birkenring",
        "String",
        "Rendering",
        "Buffering",
        "Clustering",
        "Measuring",
        "Filtering",
        "Ordering",
    ]
    .iter()
    .enumerate()
    {
        let street = format!("{word} 13");
        let labels = [("ADRESSE", street.as_str())];
        let expected = if i < 4 { &labels[..] } else { &[] };
        for (j, key) in ["Adresse", "Address", "Anschrift", "address", "street"]
            .iter()
            .enumerate()
        {
            for (p, text) in [
                format!("// {key}: {street}"),
                format!("{{\"{key}\":\"{street}\"}}"),
                format!("let {key} = \"{street}\";"),
                format!("// {key}: {street}, Mode: dev"),
            ]
            .iter()
            .enumerate()
            {
                m.check(
                    &format!("ring-label/{i}/{j}/{p}"),
                    Gate::ALL[j],
                    HINTS[p],
                    text,
                    expected,
                );
            }
        }
    }
    m.finish("Street names ending in ring and software counters");
}

#[test]
fn prose_before_a_company_does_not_change_its_vault_identity() {
    let mut m = Matrix::new();
    for (i, label) in [
        "Mandant", "Firma", "Kunde", "Kundin", "Client", "Customer", "Company",
    ]
    .iter()
    .enumerate()
    {
        for (j, company) in [
            "Kronenberg Maschinenbau AG",
            "Sonnenquell Robotik GmbH",
            "Feldquell GmbH",
            "File Handler AG",
            "Glacier Software Inc.",
            "Hochwald Technik KG",
            "Northstar Example LLC",
        ]
        .iter()
        .enumerate()
        {
            for (p, template) in [
                "CLAUDE.md: LABEL NAME, Ansprechpartnerin: Dr. Florian Zimmermann.",
                "LABEL NAME, Kontakt: Dr. Florian Zimmermann.",
                "System: LABEL NAME",
                "// LABEL NAME",
                "/// System: LABEL NAME; Contact: Dr. Florian Zimmermann.",
                "const meta = \"LABEL NAME\";",
                "# LABEL NAME | Contact: Dr. Florian Zimmermann.",
                "/* LABEL NAME */",
            ]
            .iter()
            .enumerate()
            {
                let mut expected = vec![("KUNDE", *company)];
                if template.contains("Florian") {
                    expected.push(("PERSON", "Dr. Florian Zimmermann"));
                }
                let text = template.replace("LABEL", label).replace("NAME", company);
                for hint in HINTS {
                    m.check(
                        &format!("company-label/{i}/{j}/{p}"),
                        Gate::ALL[(i + j + p) % 5],
                        hint,
                        &text,
                        &expected,
                    );
                }
            }
        }
        // A label-shaped word can itself be the only company name. It
        // cannot be trimmed if that would leave a standalone legal form.
        for (p, suffix) in ["AG", "GmbH", "LLC"].iter().enumerate() {
            let company = format!("{label} {suffix}");
            for hint in HINTS {
                m.check(
                    &format!("company-word/{i}/{p}"),
                    Gate::ALL[i % 5],
                    hint,
                    &format!("// Firma: {company}"),
                    &[("KUNDE", &company)],
                );
            }
        }
    }
    m.finish("Stable company spans with adjacent labels");
}

#[test]
fn an_explicit_company_field_keeps_a_label_shaped_first_word() {
    let mut m = Matrix::new();
    for (i, label) in ["Kunde", "Mandant", "Firma", "Company", "Client"]
        .iter()
        .enumerate()
    {
        for (j, head) in ["Company", "Client", "Kunde", "Firma", "Mandant"]
            .iter()
            .enumerate()
        {
            for (p, tail) in ["Waldheim AG", "Solutions GmbH", "Systems Inc."]
                .iter()
                .enumerate()
            {
                let company = format!("{head} {tail}");
                for (k, text) in [
                    format!("// {label}: {company}"),
                    format!("{label}: {company}\n"),
                    format!("let {label} = \"{company}\";"),
                    format!("{{\"{label}\":\"{company}\"}}"),
                    format!("// {label} {company}"),
                ]
                .iter()
                .enumerate()
                {
                    for hint in HINTS {
                        m.check_from(
                            &format!("explicit-company/{i}/{j}/{p}/{k}"),
                            Gate::ALL[(p + i + k) % 5],
                            hint,
                            text,
                            label.len(),
                            &[("KUNDE", &company)],
                        );
                    }
                }
            }
        }
    }
    m.finish("Leading label inside explicit company fields");
}
