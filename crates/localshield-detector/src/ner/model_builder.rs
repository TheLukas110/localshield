//! Reproducible synthetic trainer and INT8 ONNX `ModelProto` exporter for Stage 2 NER.
//!
//! Used during model generation and unit tests to build 100% synthetic, MIT-licensed,
//! INT8-quantized multilingual (DE/EN) token-classification `.onnx` models and
//! adversarial ONNX test fixtures without external dependencies or network downloads.

use std::collections::{BTreeMap, HashSet};

use super::export::{
    AttributeProto, DataType, GraphProto, ModelProto, NodeProto, OpsetIdProto, ShapeDim,
    TensorProto, ValueInfoProto, encode_model_proto,
};
use super::tokenizer::{WordPieceTokenizer, pre_tokenize};

pub(crate) const NUM_LABELS: usize = 7;
pub(crate) const HIDDEN_DIM: usize = 64;
pub(crate) const ATTN_DIM: usize = 32;

/// Deterministic xorshift64* PRNG for reproducible synthetic dataset & weight initialization.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn usize_below(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn choose<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.usize_below(slice.len())]
    }

    fn f32_uniform(&mut self, lo: f32, hi: f32) -> f32 {
        let u = ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
        lo + u * (hi - lo)
    }

    fn chance(&mut self, p: f32) -> bool {
        self.f32_uniform(0.0, 1.0) < p
    }
}

/// Builds the multilingual (DE/EN) cased WordPiece vocabulary (~2,400 tokens).
pub(crate) fn build_multilingual_vocab() -> Vec<String> {
    let mut vocab = Vec::with_capacity(2600);
    let mut seen = HashSet::with_capacity(2600);
    let mut push = |tok: &str| {
        if !tok.is_empty() && seen.insert(tok.to_owned()) {
            vocab.push(tok.to_owned());
        }
    };

    // 0..4: Mandatory WordPiece special tokens
    for sp in ["[PAD]", "[UNK]", "[CLS]", "[SEP]"] {
        push(sp);
    }

    // Printable ASCII & German/European characters (both word-initial and ## continuation)
    for b in 33u8..=126u8 {
        let s = (b as char).to_string();
        push(&s);
        push(&format!("##{s}"));
    }
    for ch in [
        'Ä', 'Ö', 'Ü', 'ä', 'ö', 'ü', 'ß', '€', '–', '—', '§', 'é', 'è', 'ê', 'á', 'à', 'ó', 'ú',
        'ñ', 'ç',
    ] {
        let s = ch.to_string();
        push(&s);
        push(&format!("##{s}"));
    }

    // 2-digit chunks (initial and continuation) for PLZ (4-5 digits), house numbers, years
    for d in 0..100 {
        push(&format!("{d:02}"));
        push(&format!("##{d:02}"));
    }
    for d in 0..10 {
        push(&format!("##{d}"));
    }

    // Title-Case 2-letter and 3-letter prefixes (crucial for unseen capitalized names!)
    let upper_starts = [
        'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R',
        'S', 'T', 'U', 'V', 'W', 'Z', 'Ä', 'Ö', 'Ü',
    ];
    let lower_seconds = [
        'a', 'e', 'i', 'o', 'u', 'ä', 'ö', 'ü', 'l', 'r', 'h', 'n', 't', 'p', 'w',
    ];
    for &u in &upper_starts {
        for &l in &lower_seconds {
            push(&format!("{u}{l}"));
        }
    }
    for tri in [
        "Sch", "St", "Sp", "Str", "Chr", "Th", "Ph", "Wh", "Br", "Cr", "Dr", "Fr", "Gr", "Kr",
        "Pr", "Tr", "Bl", "Cl", "Fl", "Gl", "Kl", "Pl", "Sl", "Mc", "Mac", "Al", "au", "ei", "eu",
        "ie", "sch",
    ] {
        push(tri);
    }

    // ALL-CAPS continuation bigrams so ALL-CAPS headers decompose distinctly from Title-Case
    for sub in [
        "##RE", "##CH", "##NU", "##NG", "##DI", "##EN", "##ST", "##LE", "##IS", "##TU", "##VE",
        "##RT", "##RA", "##TI", "##CK", "##ET", "##AB", "##BU", "##UN", "##ER", "##TE", "##AN",
        "##IN", "##ON", "##AL", "##OR", "##AR", "##IT", "##AT", "##ES", "##DE", "##EUR", "##CHF",
        "##USD",
    ] {
        push(sub);
    }

    // Common lowercase continuation bigrams & trigrams
    for sub in [
        "##er", "##en", "##ch", "##in", "##rg", "##nd", "##st", "##ck", "##tz", "##hn", "##ll",
        "##nn", "##ss", "##tt", "##ig", "##ik", "##is", "##us", "##ia", "##io", "##as", "##os",
        "##es", "##an", "##on", "##un", "##el", "##al", "##ol", "##ul", "##ar", "##or", "##ur",
        "##ir", "##au", "##ei", "##eu", "##ie", "##äu", "##ung", "##ion", "##keit", "##heit",
        "##schaft", "##lich", "##isch", "##bar", "##sam", "##los", "##ing", "##tion", "##ment",
        "##ness", "##able", "##ible", "##ful", "##less", "##ous", "##ive",
    ] {
        push(sub);
    }

    // Morphological street & address suffixes + standalone street words (DE/AT/CH/EN)
    for sub in [
        "##straße",
        "##strasse",
        "##str",
        "##platz",
        "##gasse",
        "##weg",
        "##allee",
        "##damm",
        "##ring",
        "##ufer",
        "##markt",
        "##hof",
        "##brücke",
        "##park",
        "##feld",
        "##wald",
        "##garten",
        "##promenade",
        "##steig",
        "##chaussee",
        "##burg",
        "##furt",
        "##stadt",
        "##dorf",
        "##heim",
        "##hausen",
        "##kirchen",
        "##ingen",
        "##bach",
        "##thal",
        "##tal",
        "##wil",
        "##ikon",
        "##ville",
        "##chester",
        "##field",
    ] {
        push(sub);
    }
    for w in [
        "Straße",
        "Strasse",
        "Str",
        "Platz",
        "Gasse",
        "Weg",
        "Allee",
        "Ring",
        "Damm",
        "Ufer",
        "Markt",
        "Am",
        "Alten",
        "Neuen",
        "Oberen",
        "Unteren",
        "Street",
        "St",
        "Avenue",
        "Ave",
        "Road",
        "Rd",
        "Boulevard",
        "Blvd",
        "Drive",
        "Lane",
        "Ln",
        "Way",
        "Court",
        "Terrace",
        "Place",
        "Square",
        "Parkway",
    ] {
        push(w);
    }

    // DACH / EU / EN cities
    for city in CITIES {
        push(city);
    }

    // Legal entity forms & tokens (DE/AT/CH/EU/EN)
    for lf in [
        "GmbH", "AG", "KG", "OHG", "PartG", "mbB", "UG", "SE", "KGaA", "GbR", "eG", "Stiftung",
        "Co", "Inc", "Ltd", "LLC", "LLP", "Corp", "PLC", "SARL", "AB", "Oy", "Holding", "Holdings",
    ] {
        push(lf);
    }

    // Company descriptor words & morphological suffixes
    for sub in [
        "##werk",
        "##werke",
        "##technik",
        "##mechanik",
        "##logistik",
        "##beratung",
        "##systeme",
        "##bau",
        "##handel",
        "##verlag",
        "##medien",
        "##finanz",
        "##energie",
        "##chemie",
        "##metall",
        "##blick",
        "##stern",
        "##land",
        "##wälder",
        "##labs",
        "##tech",
        "##cloud",
        "##soft",
        "##med",
        "##bio",
    ] {
        push(sub);
    }
    for w in ORG_DESCRIPTORS {
        push(w);
    }
    for w in ORG_STEMS_KNOWN {
        push(w);
    }

    // Person titles, particles, given names, surname suffixes & known surnames
    for t in [
        "Dr", "Prof", "Dipl", "Ing", "Mag", "med", "rer", "nat", "jur", "von", "van", "der", "de",
        "del", "zu", "zur",
    ] {
        push(t);
    }
    for sub in [
        "##mann",
        "##berg",
        "##berger",
        "##stein",
        "##steiner",
        "##meier",
        "##meyer",
        "##mayer",
        "##maier",
        "##mair",
        "##müller",
        "##mueller",
        "##schmidt",
        "##schmitt",
        "##schmid",
        "##schneider",
        "##fischer",
        "##weber",
        "##wagner",
        "##becker",
        "##schulz",
        "##hoffmann",
        "##hofmann",
        "##koch",
        "##bauer",
        "##richter",
        "##klein",
        "##wolf",
        "##schröder",
        "##neumann",
        "##schwarz",
        "##zimmermann",
        "##braun",
        "##krüger",
        "##krämer",
        "##hartmann",
        "##lange",
        "##werner",
        "##krause",
        "##lehmann",
        "##huber",
        "##gruber",
        "##hofer",
        "##brunner",
        "##keller",
        "##lindner",
        "##martinez",
        "##garcia",
        "##lopez",
        "##smith",
        "##johnson",
        "##williams",
        "##brown",
        "##jones",
        "##miller",
        "##davis",
        "##wilson",
        "##anderson",
        "##taylor",
        "##jenkins",
        "##connor",
        "##sullivan",
        "##son",
        "##sen",
        "##ton",
        "##ley",
        "##wood",
        "##well",
        "##ford",
        "##ski",
        "##owski",
        "##ova",
        "##ez",
        "##ian",
        "##ias",
        "##ina",
        "##ine",
        "##ela",
        "##ika",
    ] {
        push(sub);
    }
    for gn in GIVEN_NAMES {
        push(gn);
    }
    for sn in SURNAMES_KNOWN {
        push(sn);
    }

    // Context cues & common DE/EN prepositions, verbs, articles, JSON keys, negative nouns & code tokens
    for cue in CONTEXT_AND_COMMON_WORDS {
        push(cue);
    }

    vocab
}

const CITIES: &[&str] = &[
    "Berlin",
    "München",
    "Hamburg",
    "Köln",
    "Frankfurt",
    "Stuttgart",
    "Düsseldorf",
    "Leipzig",
    "Dortmund",
    "Essen",
    "Bremen",
    "Dresden",
    "Hannover",
    "Nürnberg",
    "Bonn",
    "Münster",
    "Karlsruhe",
    "Mannheim",
    "Augsburg",
    "Wiesbaden",
    "Freiburg",
    "Heidelberg",
    "Darmstadt",
    "Regensburg",
    "Ulm",
    "Kiel",
    "Lübeck",
    "Rostock",
    "Erfurt",
    "Mainz",
    "Potsdam",
    "Wien",
    "Graz",
    "Linz",
    "Salzburg",
    "Innsbruck",
    "Klagenfurt",
    "Bregenz",
    "Zürich",
    "Genf",
    "Basel",
    "Lausanne",
    "Bern",
    "Winterthur",
    "Luzern",
    "Lugano",
    "Zug",
    "London",
    "Manchester",
    "Dublin",
    "Paris",
    "Madrid",
    "Barcelona",
    "Amsterdam",
    "Milano",
    "Boston",
    "Chicago",
    "Seattle",
    "Austin",
    "Springfield",
];

const ORG_STEMS_KNOWN: &[&str] = &[
    "Musterwerk",
    "Alpenblick",
    "Helvetia",
    "Donauwerk",
    "Iberica",
    "Nordstern",
    "Rheinland",
    "Bavaria",
    "Hanse",
    "Westfalen",
    "Südwest",
    "Elbtal",
    "Isar",
    "Taunus",
    "Bodensee",
    "Northbridge",
    "Horizon",
    "Meridian",
    "Pinnacle",
    "Vanguard",
    "Bluestone",
    "Oakridge",
    "Silverline",
    "Solvay",
    "Apex",
    "Vertex",
];

const ORG_DESCRIPTORS: &[&str] = &[
    "Software",
    "Logistik",
    "Cloud",
    "Systems",
    "Beratung",
    "Medizintechnik",
    "Steuerberatung",
    "Soluciones",
    "Maschinenbau",
    "Feinmechanik",
    "Immobilien",
    "Consulting",
    "Solutions",
    "Analytics",
    "BioLabs",
    "Technologies",
    "Technologie",
    "Technik",
    "Services",
    "Digital",
    "Engineering",
    "Logistics",
    "Group",
    "Gruppe",
    "Partners",
    "Partner",
    "Media",
    "Verlag",
    "Energie",
    "Finanz",
    "Capital",
    "Ventures",
    "Industrie",
    "Handel",
    "Pharma",
    "Robotics",
    "Security",
    "Networks",
];

const GIVEN_NAMES: &[&str] = &[
    "Hannah",
    "Lukas",
    "Katrin",
    "Tobias",
    "Markus",
    "Sofia",
    "Sabine",
    "Claudia",
    "Florian",
    "Johannes",
    "Maximilian",
    "Alexander",
    "Andreas",
    "Christian",
    "Stefan",
    "Thomas",
    "Michael",
    "Martin",
    "Daniel",
    "Matthias",
    "Sebastian",
    "Felix",
    "Leon",
    "Jonas",
    "Paul",
    "Jan",
    "Philipp",
    "Moritz",
    "julian",
    "Julian",
    "Simon",
    "David",
    "Julia",
    "Anna",
    "Laura",
    "Sarah",
    "Lisa",
    "Katharina",
    "Stefanie",
    "Susanne",
    "Monika",
    "Petra",
    "Sandra",
    "Maria",
    "Lena",
    "Emma",
    "Clara",
    "Sophie",
    "Marie",
    "Johanna",
    "Franziska",
    "Melanie",
    "Nadine",
    "Anja",
    "Tanja",
    "Birgit",
    "Heike",
    "Karin",
    "Ulrike",
    " Elena",
    "Elena",
    "Marco",
    "Carlos",
    "Claire",
    "Jean",
    "Pierre",
    "James",
    "John",
    "Robert",
    "William",
    "Richard",
    "Matthew",
    "Andrew",
    "Christopher",
    "Joseph",
    "Thomas",
    "Charles",
    "Jennifer",
    "Jessica",
    "Emily",
    "Elizabeth",
    "Linda",
    "Susan",
    "Barbara",
    "Margaret",
    "Alice",
    "Rachel",
    "Rebecca",
    "aman",
    "Amanda",
    "Max",
    "Erika",
];

const SURNAMES_KNOWN: &[&str] = &[
    "Bergmann",
    "Lindner",
    "Obermaier",
    "Keller",
    "Brunner",
    "Martinez",
    "Richter",
    "Mustermann",
    "Müller",
    "Schmidt",
    "Schneider",
    "Fischer",
    "Weber",
    "Meyer",
    "Wagner",
    "Becker",
    "Schulz",
    "Hoffmann",
    "Hofmann",
    "Koch",
    "Bauer",
    "Klein",
    "Wolf",
    "Schröder",
    "Neumann",
    "Schwarz",
    "Zimmermann",
    "Braun",
    "Krüger",
    "Krämer",
    "Hartmann",
    "Lange",
    "Schmitt",
    "Werner",
    "Krause",
    "Meier",
    "Lehmann",
    "Huber",
    "Gruber",
    "Hofer",
    "Steiner",
    "Mayer",
    "Berger",
    "Wagenknecht",
    "Hohenstein",
    "Smith",
    "Johnson",
    "Williams",
    "Brown",
    "Jones",
    "Miller",
    "Davis",
    "Wilson",
    "Anderson",
    "Taylor",
    "Jenkins",
    "Connor",
    "Sullivan",
    "Thompson",
    "Garcia",
    "Lopez",
];

const CONTEXT_AND_COMMON_WORDS: &[&str] = &[
    // Context cues & salutations
    "Herr",
    "Herrn",
    "Frau",
    "Mr",
    "Mrs",
    "Ms",
    "z",
    "Hd",
    "Aussteller",
    "Empfänger",
    "Ansprechpartner",
    "Ansprechpartnerin",
    "Test",
    "Kunde",
    "Kundin",
    "Mandant",
    "Firma",
    "Kontakt",
    "Projektleitung",
    "Freiberuflicher",
    "Berater",
    "Beraterin",
    "Grenzgänger",
    "Nachweis",
    "Geschäftsführer",
    "Inhaber",
    "Autor",
    "Lieferadresse",
    "Rechnungsadresse",
    "Adresse",
    "Anschrift",
    "Sitz",
    "Standort",
    "Zwischen",
    "zwischen",
    "und",
    "oder",
    "für",
    "von",
    "an",
    "bei",
    "mit",
    "in",
    "auf",
    "aus",
    "nach",
    "über",
    "unter",
    "durch",
    "der",
    "die",
    "das",
    "dem",
    "den",
    "des",
    "ein",
    "eine",
    "einem",
    "einen",
    "einer",
    "ist",
    "sind",
    "war",
    "wurde",
    "wird",
    "bitte",
    "Bitte",
    "Sie",
    "unser",
    "mein",
    "Meine",
    "the",
    "and",
    "or",
    "for",
    "from",
    "with",
    "between",
    "by",
    "at",
    "to",
    "in",
    "on",
    "of",
    "is",
    "was",
    "were",
    "please",
    "Please",
    "signed",
    "reviewed",
    "contact",
    "customer",
    "client",
    "recipient",
    "address",
    "company",
    "author",
    "rows",
    "action",
    "iban",
    "tax",
    "id",
    "email",
    // Negative German & English business nouns, countries, currencies, identifiers
    "RECHNUNG",
    "Rechnung",
    "DIENSTLEISTUNGSVERTRAG",
    "Vertrag",
    "Synthetisches",
    "Muster",
    "Nr",
    "Ticket",
    "SUP",
    "Doppelte",
    "Abbuchung",
    "Beschreibung",
    "Karte",
    "Betrag",
    "Rechnungsbetrag",
    "Nettobetrag",
    "Gesamtbetrag",
    "Gesamtpreis",
    "Lizenzgebühr",
    "Konto",
    "Abrechnungskonto",
    "Zahlungskonto",
    "Staging",
    "Leistungszeitraum",
    "Tagen",
    "Werktagen",
    "Monats",
    "Ende",
    "überweisen",
    "erstatten",
    "zurück",
    "Checkout",
    "erfolgte",
    "um",
    "Uhr",
    "IP",
    "IBAN",
    "SEPA",
    "USt",
    "IdNr",
    "UID",
    "MWST",
    "TVA",
    "IVA",
    "Steuernummer",
    "Steuer",
    "SVNR",
    "AHV",
    "Tel",
    "Mail",
    "EUR",
    "CHF",
    "USD",
    "CLAUDE",
    "md",
    "Projektkontext",
    "Entwicklerteam",
    "Integration",
    "Verwende",
    "immer",
    "idiomatisches",
    "ohne",
    "unsafe",
    "Deutschland",
    "Österreich",
    "Schweiz",
    "Spanien",
    "Frankreich",
    "Italien",
    "Bayern",
    "Europa",
    "Europe",
    "Lieferant",
    "Niederlassung",
    "Personalstamm",
    "Dienstnehmer",
    "ÖGK",
    "Bestellung",
    "Kundennummer",
    "Lieferschein",
    "ISBN",
    "Artikel",
    "EAN",
    "Freigabe",
    "Release",
    "Ungültige",
    "Prüfziffern",
    "Keine",
    "gültigen",
    "Gefunden",
    "Prüfe",
    "Rückgabe",
    // Programming & tech tokens (hard negatives!)
    "use",
    "fn",
    "pub",
    "let",
    "mut",
    "const",
    "struct",
    "enum",
    "impl",
    "dyn",
    "std",
    "collections",
    "error",
    "Error",
    "Result",
    "Option",
    "Vec",
    "String",
    "Box",
    "HashMap",
    "Some",
    "None",
    "Ok",
    "Err",
    "usize",
    "i64",
    "i32",
    "u8",
    "f32",
    "bool",
    "str",
    "import",
    "export",
    "return",
    "async",
    "await",
    "function",
    "class",
    "def",
    "React",
    "PostgreSQL",
    "Anthropic",
    "OpenAI",
    "GitHub",
    "GitLab",
    "Tokio",
    "Axum",
    "Kubernetes",
    "TypeScript",
    "Rust",
    "Serde",
    "Deserialize",
    "Serialize",
    "Docker",
    "Linux",
    "Windows",
    "Stripe",
    "Claude",
    "Code",
    "Codex",
    "Cursor",
    "Antigravity",
    "Presidio",
    "Tauri",
    "Redis",
    "SQLite",
    "MongoDB",
    "MySQL",
    "Python",
    "JavaScript",
    "commit",
    "sha256",
    "integrity",
    "NODE",
    "ENV",
    "PORT",
    "HOST",
    "LOG",
    "LEVEL",
    "TZ",
    "APP",
    "NAME",
    "API",
    "BASE",
    "URL",
    "DATABASE",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "KEY",
    "WARN",
    "INFO",
    "ERROR",
    "Bearer",
    "Authorization",
];

// ---------------------------------------------------------------------------
// Synthetic Sentence Generator (word-level spans with BIO labels)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AnnotatedSpan {
    text: String,
    kind: Option<u8>, // None => O, Some(1) => PER, Some(3) => ORG, Some(5) => LOC
}

fn plain(s: impl Into<String>) -> AnnotatedSpan {
    AnnotatedSpan {
        text: s.into(),
        kind: None,
    }
}

fn per(s: impl Into<String>) -> AnnotatedSpan {
    AnnotatedSpan {
        text: s.into(),
        kind: Some(1),
    }
}

fn org(s: impl Into<String>) -> AnnotatedSpan {
    AnnotatedSpan {
        text: s.into(),
        kind: Some(3),
    }
}

fn loc(s: impl Into<String>) -> AnnotatedSpan {
    AnnotatedSpan {
        text: s.into(),
        kind: Some(5),
    }
}

fn gen_person(rng: &mut Rng) -> String {
    // 35% novel synthesized subword stems so the model learns morphological generalization!
    let first = if rng.chance(0.35) {
        const P1: &[&str] = &[
            "Fab", "Val", "Hen", "Mar", "Cor", "Ben", "Dom", "The", "Ver", "Nik", "Kon", "Leo",
            "Ros", "Fried", "Ger", "Wil", "ber", "An", "Chris", "diet",
        ];
        const P2: &[&str] = &[
            "ian", "entin", "rik", "lene", "nelia", "edikt", "inik", "resa", "onika", "las", "rad",
            "pold", "witha", "erike", "hard", "helm", "tram", "tonia", "tina", "mar",
        ];
        let mut s = (*rng.choose(P1)).to_owned();
        if let Some(first_ch) = s.chars().next() {
            if first_ch.is_lowercase() {
                let up: String = first_ch.to_uppercase().collect();
                s.replace_range(0..first_ch.len_utf8(), &up);
            }
        }
        s.push_str(rng.choose::<&str>(P2));
        s
    } else {
        rng.choose(GIVEN_NAMES).trim().to_owned()
    };

    let last = if rng.chance(0.40) {
        const S1: &[&str] = &[
            "Wagen", "Silber", "Kron", "Linden", "Buchen", "Eichen", "Falken", "Rosen", "Adler",
            "Sonnen", "Winter", "Sommer", "Tannen", "Felsen", "wiesen", "Brücken", "Hafen",
            "Mühlen", "Kirch", "Burg", "North", "West", "ash", "Oak", "fair",
        ];
        const S2: &[&str] = &[
            "mann",
            "berg",
            "berger",
            "stein",
            "steiner",
            "meier",
            "meyer",
            "müller",
            "schmidt",
            "hofer",
            "huber",
            "bauer",
            "richter",
            "keller",
            "brunner",
            "lindner",
            "hofmann",
            "krämer",
            "zimmermann",
            "ford",
            "ton",
            "ley",
            "son",
            "wood",
        ];
        let mut s = (*rng.choose(S1)).to_owned();
        if let Some(first_ch) = s.chars().next() {
            if first_ch.is_lowercase() {
                let up: String = first_ch.to_uppercase().collect();
                s.replace_range(0..first_ch.len_utf8(), &up);
            }
        }
        s.push_str(rng.choose::<&str>(S2));
        s
    } else {
        (*rng.choose(SURNAMES_KNOWN)).to_owned()
    };

    let r = rng.f32_uniform(0.0, 1.0);
    if r < 0.16 {
        format!("Dr. {first} {last}")
    } else if r < 0.22 {
        format!("Prof. Dr. {first} {last}")
    } else if r < 0.28 {
        let last2 = *rng.choose(SURNAMES_KNOWN);
        format!("{first} {last}-{last2}")
    } else if r < 0.33 {
        format!("{first} von {last}")
    } else if r < 0.37 {
        format!("{first} O'{last}")
    } else {
        format!("{first} {last}")
    }
}

fn gen_org(rng: &mut Rng) -> String {
    let stem = if rng.chance(0.45) {
        const A: &[&str] = &[
            "Schwarz", "Silber", "Kronen", "Alpen", "Donau", "Rhein", "Nord", "Süd", "Ost", "West",
            "Elb", "Isar", "Taunus", "Hanse", "Berg", "Tal", "Stern", "Sonnen", "Eichen", "Falken",
            "North", "Blue", "Silver", "Oak", "Green", "Bright", "Clear", "Red",
        ];
        const B: &[&str] = &[
            "wälder", "werk", "werke", "blick", "stern", "land", "feld", "bach", "stein", "tal",
            "burg", "stadt", "bridge", "stone", "line", "ridge", "point", "wave", "gate",
        ];
        format!("{}{}", rng.choose(A), rng.choose(B))
    } else {
        (*rng.choose(ORG_STEMS_KNOWN)).to_owned()
    };

    const LEGAL_DE: &[&str] = &[
        "GmbH",
        "AG",
        "GmbH & Co. KG",
        "KG",
        "PartG",
        "PartG mbB",
        "SE",
        "UG",
        "OHG",
    ];
    const LEGAL_INTL: &[&str] = &[
        "S.L.", "S.A.", "Inc.", "Ltd.", "LLC", "Corp.", "B.V.", "PLC",
    ];
    let suffix = if rng.chance(0.75) {
        *rng.choose(LEGAL_DE)
    } else {
        *rng.choose(LEGAL_INTL)
    };

    let n_desc = rng.usize_below(10);
    if n_desc < 2 {
        format!("{stem} {suffix}")
    } else if n_desc < 8 {
        let d1 = *rng.choose(ORG_DESCRIPTORS);
        format!("{stem} {d1} {suffix}")
    } else {
        let d1 = *rng.choose(ORG_DESCRIPTORS);
        let d2 = *rng.choose(ORG_DESCRIPTORS);
        if d1 == d2 {
            format!("{stem} {d1} {suffix}")
        } else {
            format!("{stem} {d1} {d2} {suffix}")
        }
    }
}

fn gen_address(rng: &mut Rng) -> String {
    let style = rng.usize_below(10);
    if style < 6 {
        // Fused DACH street: Friedrichstraße 114a, 10117 Berlin / Bahnhofstrasse 42, 8001 Zürich
        const STEMS: &[&str] = &[
            "Friedrich",
            "Bahnhof",
            "Haupt",
            "Goethe",
            "Schiller",
            "Kurfürsten",
            "Linden",
            "Berliner",
            "Münchner",
            "Wiener",
            "See",
            "Markt",
            "Rathaus",
            "Schloss",
            "Garten",
            "Mozart",
            "Lessing",
            "Kant",
            "Humboldt",
            "Bismarck",
            "Leopold",
            " Maximilian",
            "Kaiser",
            "König",
            "Industrie",
            "Park",
            "Wald",
            "Berg",
            "Tal",
        ];
        const SUFFIXES: &[&str] = &[
            "straße", "strasse", "platz", "gasse", "weg", "allee", "damm", "ring", "ufer",
        ];
        let stem = rng.choose(STEMS).trim();
        let suf = *rng.choose(SUFFIXES);
        let num = 1 + rng.usize_below(240);
        let letter = match rng.usize_below(6) {
            0 => "a",
            1 => "b",
            _ => "",
        };
        let is_ch_at = suf == "strasse" || rng.chance(0.30);
        let plz = if is_ch_at {
            format!("{}", 1000 + rng.usize_below(8900))
        } else {
            format!("{:05}", 10115 + rng.usize_below(89000))
        };
        let city = *rng.choose(CITIES);
        format!("{stem}{suf} {num}{letter}, {plz} {city}")
    } else if style < 8 {
        // Multi-word DACH street: Mariahilfer Straße 77, 1060 Wien
        const FIRST: &[&str] = &[
            "Mariahilfer",
            "Kärntner",
            "Frankfurter",
            "Leipziger",
            "Hamburger",
            "Zürcher",
            "Basler",
            "Salzburger",
            "Alte",
            "Neue",
            "Große",
            "Kleine",
        ];
        const KIND: &[&str] = &[
            "Straße", "Strasse", "Platz", "Ring", "Allee", "Gasse", "Weg",
        ];
        let f = *rng.choose(FIRST);
        let k = *rng.choose(KIND);
        let num = 1 + rng.usize_below(150);
        let plz = if rng.chance(0.5) {
            format!("{}", 1010 + rng.usize_below(8000))
        } else {
            format!("{:05}", 10115 + rng.usize_below(88000))
        };
        let city = *rng.choose(CITIES);
        format!("{f} {k} {num}, {plz} {city}")
    } else {
        // English street address: 221B Baker Street, London
        const EN_NAMES: &[&str] = &[
            "Baker",
            "Evergreen",
            "Market",
            "Oxford",
            "Cambridge",
            "oak",
            "Maple",
            "Victoria",
            "King",
            "Queen",
            "High",
            "Broad",
            "Madison",
            "Lexington",
            "Amphitheatre",
        ];
        const EN_KINDS: &[&str] = &[
            "Street",
            "Avenue",
            "Road",
            "Boulevard",
            "Drive",
            "Lane",
            "Terrace",
            "Parkway",
            "Square",
        ];
        let mut st = (*rng.choose(EN_NAMES)).to_owned();
        if st == "oak" {
            st = "Oak".to_owned();
        }
        let kind = *rng.choose(EN_KINDS);
        let num = 1 + rng.usize_below(1800);
        let suf = if rng.chance(0.2) { "B" } else { "" };
        let city = *rng.choose(&[
            "London",
            "Manchester",
            "Dublin",
            "Boston",
            "Chicago",
            "Seattle",
            "Austin",
            "Springfield",
        ]);
        format!("{num}{suf} {st} {kind}, {city}")
    }
}

fn generate_training_example(rng: &mut Rng, idx: usize) -> Vec<AnnotatedSpan> {
    match idx % 25 {
        // 0..2: German B2B Invoice (Rechnung) fragments
        0 | 1 => {
            let o1 = gen_org(rng);
            let a1 = gen_address(rng);
            let p1 = gen_person(rng);
            let o2 = gen_org(rng);
            let a2 = gen_address(rng);
            let p2 = gen_person(rng);
            let sal = *rng.choose(&[
                "z. Hd. Herrn ",
                "z. Hd. Frau ",
                "Ansprechpartner: ",
                "Herrn ",
            ]);
            let tail = if rng.chance(0.5) {
                "\nBitte überweisen Sie den Betrag innerhalb von 14 Tagen."
            } else {
                "\n\nLeistungszeitraum: 01.11.2026 – 30.11.2026\nNettobetrag: 4.200,00 EUR | Gesamtbetrag: 4.998,00 EUR\nBitte überweisen Sie den Betrag innerhalb von 14 Tagen auf unser Konto:\nIBAN: DE89 3704 0044 0532 0130 00"
            };
            vec![
                plain(format!(
                    "RECHNUNG Nr. RE-2026-{:06}\n\nAussteller: ",
                    1000 + rng.usize_below(900_000)
                )),
                org(o1),
                plain(", "),
                loc(a1),
                plain("\nAnsprechpartnerin: "),
                per(p1),
                plain(
                    "\nE-Mail: buchhaltung@muster.example | Tel: +49 30 5550140\nUSt-IdNr.: DE123456788 | Steuernummer: 11/222/33333\n\nEmpfänger: ",
                ),
                org(o2),
                plain(", "),
                loc(a2),
                plain(format!("\n{sal}")),
                per(p2),
                plain(tail),
            ]
        }
        // 2..4: DACH Cross-Border Contract fragments (with bare country hard negatives!)
        2 | 3 => {
            let o1 = gen_org(rng);
            let a1 = gen_address(rng);
            let o2 = gen_org(rng);
            let a2 = gen_address(rng);
            let p1 = gen_person(rng);
            let p2 = gen_person(rng);
            let p3 = gen_person(rng);
            vec![
                plain("DIENSTLEISTUNGSVERTRAG (Synthetisches Muster)\n\nZwischen der "),
                org(o1),
                plain(", "),
                loc(a1),
                plain(" (UID: CHE-116.281.710 MWST, Konto: CH93 0076 2011 6238 5295 7) und der "),
                org(o2),
                plain(", "),
                loc(a2),
                plain(" (UID: ATU13585627).\n\nProjektleitung Österreich: "),
                per(p1),
                plain(
                    " (SVNR: 1237 010180, Tel.: +43 1 5550199).\nFreiberuflicher Berater Deutschland: ",
                ),
                per(p2),
                plain(" (Steuer-ID: 86 095 742 719).\nGrenzgänger-Nachweis Schweiz: "),
                per(p3),
                plain(" (AHV-Nr.: 756.1234.5678.97)."),
            ]
        }
        // 4: Customer Support Ticket
        4 => {
            let p1 = gen_person(rng);
            let o1 = gen_org(rng);
            let label_p = *rng.choose(&["Kundin: ", "Kunde: ", "Kontakt: ", "Melder: "]);
            vec![
                plain(format!(
                    "Ticket #SUP-2026-{} — Doppelte Abbuchung\n{label_p}",
                    1000 + rng.usize_below(9000)
                )),
                per(p1),
                plain(" (kunde@test.example)\nFirma: "),
                org(o1),
                plain(
                    "\nBeschreibung: Meine Karte 4000 0012 3456 7899 wurde zweimal belastet. Bitte erstatten Sie den Betrag auf mein Konto ES91 2100 0418 4502 0005 1332 zurück. Der Checkout erfolgte um 14:22 Uhr von der IP 85.214.132.117.",
                ),
            ]
        }
        // 5: CLAUDE.md / AGENTS.md System Prompt (Gate 2) with single-word codename negative + tech negative
        5 => {
            let codename = *rng.choose(&[
                "Nordstern",
                "Alpenblick",
                "Orion",
                "Phoenix",
                "Helios",
                "Merkur",
                "Atlas",
            ]);
            let o1 = gen_org(rng);
            let p1 = gen_person(rng);
            let lang = *rng.choose(&["Rust", "TypeScript", "Python", "PostgreSQL", "Tokio"]);
            vec![
                plain(format!(
                    "# CLAUDE.md — Projektkontext Mandant {codename}\n\nDu unterstützt das Entwicklerteam bei der SEPA-Integration für "
                )),
                org(o1),
                plain(".\nTest-Ansprechpartnerin: "),
                per(p1),
                plain(format!(
                    " (kontakt@mandant.example).\nAbrechnungskonto (Staging-Mandant): DE44 5001 0517 5407 3249 31, USt-IdNr. DE811907980.\nVerwende immer idiomatisches {lang} ohne unsafe."
                )),
            ]
        }
        // 6..8: Structured JSON / CRM / MCP Tool Outputs (Gates 4 & 5)
        6 => {
            let o1 = gen_org(rng);
            vec![
                plain("{\"rows\":[{\"customer\":\""),
                org(o1),
                plain(
                    "\",\"contact\":\"j.weber@stbg.example\",\"steuer_id\":\"65929970489\",\"svnr_at\":\"4524 150585\",\"ahv_ch\":\"756.9876.5432.17\",\"iban\":\"DE77 1001 0010 0123 4567 89\"}]}",
                ),
            ]
        }
        7 => {
            let o1 = gen_org(rng);
            let p1 = gen_person(rng);
            let a1 = gen_address(rng);
            vec![
                plain("{\"customer\":\""),
                org(o1),
                plain("\",\"contact_person\":\""),
                per(p1),
                plain("\",\"shipping_address\":\""),
                loc(a1),
                plain("\",\"status\":\"active\"}"),
            ]
        }
        // 8..11: Natural Unlabeled German Prose (no colons, entities in mid-sentence!)
        8 | 9 => {
            let p1 = gen_person(rng);
            let o1 = gen_org(rng);
            let p2 = gen_person(rng);
            let a1 = gen_address(rng);
            let sal = *rng.choose(&["Herr ", "Frau ", ""]);
            vec![
                plain("Bitte senden Sie den Vertrag für die "),
                org(o1),
                plain(format!(" an {sal}")),
                per(p1),
                plain(" oder "),
                per(p2),
                plain(" unter der Adresse "),
                loc(a1),
                plain(" zur Freigabe."),
            ]
        }
        10 => {
            // Single surname after Herr / Frau in German prose
            let sal = *rng.choose(&["Frau ", "Herr ", "Herrn "]);
            let surname = *rng.choose(SURNAMES_KNOWN);
            let o1 = gen_org(rng);
            vec![
                plain(format!("Sehr geehrte Damen und Herren, {sal}")),
                per(surname),
                plain(" von der "),
                org(o1),
                plain(" hat die Überweisung heute bestätigt."),
            ]
        }
        // 11..13: Natural English Business & Developer Prompts
        11 | 12 => {
            let p1 = gen_person(rng);
            let p2 = gen_person(rng);
            let o1 = gen_org(rng);
            let a1 = gen_address(rng);
            let prefix = *rng.choose(&["Mr. ", "Ms. ", ""]);
            vec![
                plain("Please forward the signed agreement between "),
                org(o1),
                plain(" (headquarters at "),
                loc(a1),
                plain(format!(") and {prefix}")),
                per(p1),
                plain(" to "),
                per(p2),
                plain(" before Friday."),
            ]
        }
        // 13..15: Hard Negative Source Code, Tech Allowlist & Structured Payloads (100% O)
        13 => {
            let snippet = *rng.choose(&[
                "use serde::{Deserialize, Serialize};\nuse std::collections::HashMap;\nfn process_batch(max_items: usize, berlin_offset_sec: i64) -> Result<Vec<String>, Box<dyn std::error::Error>> {\n    let stack = [\"React\", \"PostgreSQL\", \"Anthropic\", \"OpenAI\", \"GitHub\", \"Tokio\", \"Axum\", \"Kubernetes\", \"TypeScript\"];\n    Ok(stack.iter().map(|s| s.to_string()).collect())\n}",
                "{\"action\":\"verify_sepa_mandate\",\"iban\":\"AT63 2011 1000 0345 6789\",\"tax_id\":\"12345678911\",\"recipient_email\":\"finance@alpenblick.example\"}",
                "{\"request_id\":\"550e8400-e29b-41d4-a716-446655440000\",\"trace_id\":\"01942b8c-7f12-7a3e-9c01-2b4d6e8f0a12\"}",
                "NODE_ENV=production\nPORT=8080\nHOST=127.0.0.1\nLOG_LEVEL=debug\nTZ=Europe/Berlin\nAPP_NAME=localshield",
                "# CLAUDE.md\nUse Stripe sandbox key and OpenAI Codex or Claude Code with Rust and PostgreSQL on Ubuntu Linux.",
            ]);
            vec![plain(snippet)]
        }
        14 => {
            // Hard Negative: Wavect / DACH bare cities, countries, prices, dates, headers (100% O)
            let neg = *rng.choose(&[
                "IBAN Lieferant Madrid: ES73 2106 1666 1650 0740 7402. Konto Spanien: ES36 2100 1000 1050 0000 0000.",
                "Standard-Zahlungskonto für spanische Niederlassung: ES63 2107 1777 1750 0864 1969.",
                "Personalstamm Wien: SV-Nr. 4524-150585. AHV-Nr. Zürich: 756.1234.5678.97.",
                "Steuernummer (Bayern): 143/123/45678, St.-Nr. (Berlin): 11/222/33333, Steuernummer (ELSTER): 2893081508152.",
                "USt-IdNr. DE: DE123456788; UID Österreich: ATU13585627; UID Schweiz: CHE-116.281.710 MWST.",
                "Gesamtpreis: € 1.234,56 (zzgl. 49.990,00 EUR Lizenzgebühr). Freigabe am 22.12.2026 um 14:30:00 Uhr für Release v2.2.366.",
                "Rechnung: RE-2026-004812 | Bestellung: ORD-9918273645 | Kundennummer: KD-104829 | ISBN 978-3-16-148410-0 | Lieferschein: LS-20261222-0091.",
                "Ungültige Prüfziffern: DE00 3704 0044 0532 0130 00. Keine gültigen Steuer-IDs: 86095742710.",
            ]);
            vec![plain(neg)]
        }
        15 => {
            // Hard Negative: German capitalized common noun phrases & technical discussion
            let neg = *rng.choose(&[
                "Bitte prüfen Sie die Rückerstattung und den Zahlungseingang auf dem Geschäftskonto bis Freitag.",
                "Die Prüfung für <PERSON_1> (<KUNDE_1>, <EMAIL_1>) unter <ADRESSE_1> ist abgeschlossen. Rückgabe: Result<T, E>.",
                "Der lokale Proxy schützt Entwickler in Deutschland, Österreich und der Schweiz vor Datenabfluss an Cloud-APIs.",
                "2026-12-21T19:44:12Z ERROR billing::sepa failed to connect db-prod.internal.example for user max@example.test",
            ]);
            vec![plain(neg)]
        }
        // 16..18: Standalone & Multi-Entity short prompts (UserPrompt Gate 1, including post-fence prose)
        16 | 17 => {
            let p1 = gen_person(rng);
            let o1 = gen_org(rng);
            let intro = *rng.choose(&[
                "Schreibe eine kurze E-Mail an ",
                "Bitte informiere danach ",
                "Bitte prüfe für ",
                "Bitte kontaktiere ",
                "```\nBitte informiere danach ",
            ]);
            let mid = *rng.choose(&[" bei ", " bei der ", " von der "]);
            let outro = *rng.choose(&[
                " wegen der offenen Rechnung.",
                ".\n",
                " folgenden Rust-Handler mit PostgreSQL und OpenAI Codex.",
            ]);
            vec![plain(intro), per(p1), plain(mid), org(o1), plain(outro)]
        }
        18 => {
            let a1 = gen_address(rng);
            let o1 = gen_org(rng);
            vec![
                plain("Lieferadresse für "),
                org(o1),
                plain(" lautet "),
                loc(a1),
                plain("."),
            ]
        }
        // 19: Code comment / string literal containing real customer PII
        19 => {
            let o1 = gen_org(rng);
            let p1 = gen_person(rng);
            vec![
                plain("// TODO: remove hardcoded staging fixture for "),
                org(o1),
                plain(" (contact: "),
                per(p1),
                plain(")\nlet timeout_ms: u64 = 5000;"),
            ]
        }
        // 20: Standalone isolated JSON string value — Organization (`"customer": "Musterwerk GmbH"`)
        20 => {
            vec![org(gen_org(rng))]
        }
        // 21: Standalone isolated JSON string value — Person (`"contact": "Dr. Florian Zimmermann"`)
        21 => {
            vec![per(gen_person(rng))]
        }
        // 22: Standalone isolated JSON string value — Street Address (`"address": "Hauptplatz 18, 80331 München"`)
        22 => {
            vec![loc(gen_address(rng))]
        }
        // 23..=24: Standalone isolated Hard Negative JSON string values (tool schemas, prompts, statuses — 100% O)
        _ => {
            let neg = *rng.choose(&[
                "Looks up a local invoice by IBAN and customer name.",
                "Verifies DACH tax identifiers locally.",
                "Fetches a local customer record by IBAN or SVNR.",
                "Creates a SEPA transfer or validates mandate reference.",
                "Du bist ein lokaler DACH-Coding-Assistent. Halte alle Antworten präzise.",
                "Ich rufe zunächst das lokale Rechnungs-Tool mit den übergebenen Daten auf.",
                "Gefunden: Rechnung RE-2026-004812, Steuer-ID 86 095 742 719, AHV 756.1234.5678.97, Kontakt +49 30 5550140.",
                "Bitte überweisen Sie den offenen Rechnungsbetrag innerhalb von 14 Tagen.",
                "Failed to validate database connection or retry policy in production.",
                "Synthetic test configuration for local development environment.",
                "PostgreSQL und OpenAI Codex mit Anthropic Claude Code",
                "Freigabe und Prüfung der Rechnung abgeschlossen.",
            ]);
            vec![plain(neg)]
        }
    }
}

struct EncodedSample {
    ids: Vec<usize>,
    labels: Vec<usize>,
}

fn encode_annotated_sample(
    tokenizer: &WordPieceTokenizer,
    segments: &[AnnotatedSpan],
    max_len: usize,
) -> Option<EncodedSample> {
    let mut full_text = String::new();
    let mut entity_ranges: Vec<(usize, usize, u8)> = Vec::new();
    for seg in segments {
        let st = full_text.len();
        full_text.push_str(&seg.text);
        let en = full_text.len();
        if let Some(base_label) = seg.kind {
            entity_ranges.push((st, en, base_label));
        }
    }

    // Determine word-level BIO tags first, then project onto all subwords of each word.
    let words: Vec<_> = pre_tokenize(&full_text).collect();
    let mut word_labels = vec![0usize; words.len()];
    for (ent_start, ent_end, base_label) in entity_ranges {
        let mut first_word = true;
        for (wi, &(ws, we)) in words.iter().enumerate() {
            if ws >= ent_start && we <= ent_end {
                word_labels[wi] = if first_word {
                    first_word = false;
                    usize::from(base_label) // B-PER (1), B-ORG (3), B-LOC (5)
                } else {
                    usize::from(base_label + 1) // I-PER (2), I-ORG (4), I-LOC (6)
                };
            }
        }
    }

    let subwords = tokenizer.tokenize(&full_text);
    if subwords.is_empty() {
        return None;
    }
    let keep = subwords.len().min(max_len - 2);
    let mut ids = Vec::with_capacity(keep + 2);
    let mut labels = Vec::with_capacity(keep + 2);
    ids.push(tokenizer.cls_id() as usize);
    labels.push(0);
    for sw in &subwords[..keep] {
        ids.push(sw.id as usize);
        labels.push(word_labels[sw.word_idx]);
    }
    ids.push(tokenizer.sep_id() as usize);
    labels.push(0);
    Some(EncodedSample { ids, labels })
}

// ---------------------------------------------------------------------------
// Neural Network Weights, Exact Analytic Backprop, AdamW & INT8 Export
// ---------------------------------------------------------------------------

struct Param {
    w: Vec<f32>,
    g: Vec<f32>,
    m: Vec<f32>,
    v: Vec<f32>,
}

impl Param {
    fn zeros(n: usize) -> Self {
        Self {
            w: vec![0.0; n],
            g: vec![0.0; n],
            m: vec![0.0; n],
            v: vec![0.0; n],
        }
    }

    fn ones(n: usize) -> Self {
        Self {
            w: vec![1.0; n],
            g: vec![0.0; n],
            m: vec![0.0; n],
            v: vec![0.0; n],
        }
    }

    fn uniform(rng: &mut Rng, n: usize, scale: f32) -> Self {
        let mut w = Vec::with_capacity(n);
        for _ in 0..n {
            w.push(rng.f32_uniform(-scale, scale));
        }
        Self {
            w,
            g: vec![0.0; n],
            m: vec![0.0; n],
            v: vec![0.0; n],
        }
    }

    fn zero_grad(&mut self) {
        self.g.fill(0.0);
    }

    fn adamw_step(&mut self, lr: f32, wd: f32, beta1: f32, beta2: f32, bc1: f32, bc2: f32) {
        for i in 0..self.w.len() {
            let grad = self.g[i].clamp(-5.0, 5.0);
            self.w[i] *= 1.0 - lr * wd;
            self.m[i] = beta1 * self.m[i] + (1.0 - beta1) * grad;
            self.v[i] = beta2 * self.v[i] + (1.0 - beta2) * grad * grad;
            let m_hat = self.m[i] / bc1;
            let v_hat = self.v[i] / bc2;
            self.w[i] -= lr * m_hat / (v_hat.sqrt() + 1e-8);
        }
    }
}

struct NerTrainableNet {
    vocab_size: usize,
    emb: Param,   // [V, D]
    c1_w: Param,  // [D, D, 3]
    c1_b: Param,  // [D]
    ln1_g: Param, // [D]
    ln1_b: Param, // [D]
    c2_w: Param,  // [D, D, 5]
    c2_b: Param,  // [D]
    ln2_g: Param, // [D]
    ln2_b: Param, // [D]
    c3_w: Param,  // [D, D, 5] (dilation=2)
    c3_b: Param,  // [D]
    ln3_g: Param, // [D]
    ln3_b: Param, // [D]
    wq: Param,    // [D, A]
    wk: Param,    // [D, A]
    wv: Param,    // [D, D]
    wo: Param,    // [D, D]
    bo: Param,    // [D]
    ln4_g: Param, // [D]
    ln4_b: Param, // [D]
    ffn_w: Param, // [D, D]
    ffn_b: Param, // [D]
    cls_w: Param, // [D, L]
    cls_b: Param, // [L]
}

struct LnCache {
    x_hat: Vec<f32>,
    inv_std: Vec<f32>,
}

impl NerTrainableNet {
    fn new(vocab_size: usize, rng: &mut Rng) -> Self {
        let d = HIDDEN_DIM;
        let a = ATTN_DIM;
        let l = NUM_LABELS;
        let s_conv3 = (2.0 / (d * 3) as f32).sqrt();
        let s_conv5 = (2.0 / (d * 5) as f32).sqrt();
        let s_lin = (1.0 / d as f32).sqrt();
        Self {
            vocab_size,
            emb: Param::uniform(rng, vocab_size * d, 0.15),
            c1_w: Param::uniform(rng, d * d * 3, s_conv3),
            c1_b: Param::zeros(d),
            ln1_g: Param::ones(d),
            ln1_b: Param::zeros(d),
            c2_w: Param::uniform(rng, d * d * 5, s_conv5),
            c2_b: Param::zeros(d),
            ln2_g: Param::ones(d),
            ln2_b: Param::zeros(d),
            c3_w: Param::uniform(rng, d * d * 5, s_conv5),
            c3_b: Param::zeros(d),
            ln3_g: Param::ones(d),
            ln3_b: Param::zeros(d),
            wq: Param::uniform(rng, d * a, s_lin),
            wk: Param::uniform(rng, d * a, s_lin),
            wv: Param::uniform(rng, d * d, s_lin),
            wo: Param::uniform(rng, d * d, s_lin),
            bo: Param::zeros(d),
            ln4_g: Param::ones(d),
            ln4_b: Param::zeros(d),
            ffn_w: Param::uniform(rng, d * d, (2.0 / d as f32).sqrt()),
            ffn_b: Param::zeros(d),
            cls_w: Param::uniform(rng, d * l, s_lin),
            cls_b: Param::zeros(l),
        }
    }

    fn zero_grad(&mut self) {
        self.c1_w.zero_grad();
        self.c1_b.zero_grad();
        self.ln1_g.zero_grad();
        self.ln1_b.zero_grad();
        self.c2_w.zero_grad();
        self.c2_b.zero_grad();
        self.ln2_g.zero_grad();
        self.ln2_b.zero_grad();
        self.c3_w.zero_grad();
        self.c3_b.zero_grad();
        self.ln3_g.zero_grad();
        self.ln3_b.zero_grad();
        self.wq.zero_grad();
        self.wk.zero_grad();
        self.wv.zero_grad();
        self.wo.zero_grad();
        self.bo.zero_grad();
        self.ln4_g.zero_grad();
        self.ln4_b.zero_grad();
        self.ffn_w.zero_grad();
        self.ffn_b.zero_grad();
        self.cls_w.zero_grad();
        self.cls_b.zero_grad();
    }

    fn step_all(&mut self, touched_tokens: &[usize], step: u32, lr: f32) {
        let beta1 = 0.9f32;
        let beta2 = 0.999f32;
        let bc1 = 1.0 - beta1.powi(step as i32);
        let bc2 = 1.0 - beta2.powi(step as i32);
        let wd = 1e-4f32;

        // Sparse AdamW update on touched embedding rows (10x faster than iterating all V rows!)
        let d = HIDDEN_DIM;
        for &tok in touched_tokens {
            let base = tok * d;
            for j in 0..d {
                let i = base + j;
                let grad = self.emb.g[i].clamp(-5.0, 5.0);
                self.emb.g[i] = 0.0;
                self.emb.w[i] *= 1.0 - lr * wd;
                self.emb.m[i] = beta1 * self.emb.m[i] + (1.0 - beta1) * grad;
                self.emb.v[i] = beta2 * self.emb.v[i] + (1.0 - beta2) * grad * grad;
                let m_hat = self.emb.m[i] / bc1;
                let v_hat = self.emb.v[i] / bc2;
                self.emb.w[i] -= lr * m_hat / (v_hat.sqrt() + 1e-8);
            }
        }

        for p in [
            &mut self.c1_w,
            &mut self.c1_b,
            &mut self.ln1_g,
            &mut self.ln1_b,
            &mut self.c2_w,
            &mut self.c2_b,
            &mut self.ln2_g,
            &mut self.ln2_b,
            &mut self.c3_w,
            &mut self.c3_b,
            &mut self.ln3_g,
            &mut self.ln3_b,
            &mut self.wq,
            &mut self.wk,
            &mut self.wv,
            &mut self.wo,
            &mut self.bo,
            &mut self.ln4_g,
            &mut self.ln4_b,
            &mut self.ffn_w,
            &mut self.ffn_b,
            &mut self.cls_w,
            &mut self.cls_b,
        ] {
            p.adamw_step(lr, wd, beta1, beta2, bc1, bc2);
        }
        for p in [
            &mut self.ln1_b,
            &mut self.ln2_b,
            &mut self.ln3_b,
            &mut self.ln4_b,
            &mut self.cls_b,
        ] {
            let _ = p;
        }
    }

    fn forward_backward(&mut self, sample: &EncodedSample, inv_batch: f32) -> f32 {
        let s = sample.ids.len();
        let d = HIDDEN_DIM;
        let a = ATTN_DIM;
        let l = NUM_LABELS;

        // 0. Gather embeddings [S, D]
        let mut h0 = vec![0.0f32; s * d];
        for (ti, &id) in sample.ids.iter().enumerate() {
            h0[ti * d..(ti + 1) * d].copy_from_slice(&self.emb.w[id * d..(id + 1) * d]);
        }

        // 1. Block 1: Conv1D(k=3, pad=1, dil=1) + ReLU + Residual + LayerNorm
        let u1 = conv1d_seq_fwd(&h0, s, d, &self.c1_w.w, &self.c1_b.w, 3, 1, 1);
        let a1: Vec<f32> = u1.iter().map(|&v| v.max(0.0)).collect();
        let r1: Vec<f32> = h0.iter().zip(&a1).map(|(&x, &y)| x + y).collect();
        let (h1, ln1_c) = ln_fwd(&r1, s, d, &self.ln1_g.w, &self.ln1_b.w);

        // 2. Block 2: Conv1D(k=5, pad=2, dil=1) + ReLU + Residual + LayerNorm
        let u2 = conv1d_seq_fwd(&h1, s, d, &self.c2_w.w, &self.c2_b.w, 5, 2, 1);
        let a2: Vec<f32> = u2.iter().map(|&v| v.max(0.0)).collect();
        let r2: Vec<f32> = h1.iter().zip(&a2).map(|(&x, &y)| x + y).collect();
        let (h2, ln2_c) = ln_fwd(&r2, s, d, &self.ln2_g.w, &self.ln2_b.w);

        // 3. Block 3: Conv1D(k=5, pad=4, dil=2) + ReLU + Residual + LayerNorm
        let u3 = conv1d_seq_fwd(&h2, s, d, &self.c3_w.w, &self.c3_b.w, 5, 4, 2);
        let a3: Vec<f32> = u3.iter().map(|&v| v.max(0.0)).collect();
        let r3: Vec<f32> = h2.iter().zip(&a3).map(|(&x, &y)| x + y).collect();
        let (h3, ln3_c) = ln_fwd(&r3, s, d, &self.ln3_g.w, &self.ln3_b.w);

        // 4. Block 4: Scaled Dot-Product Self-Attention + Residual + LayerNorm
        let q = linear_fwd(&h3, s, d, &self.wq.w, None, a);
        let k = linear_fwd(&h3, s, d, &self.wk.w, None, a);
        let va = linear_fwd(&h3, s, d, &self.wv.w, None, d);
        let scale = 1.0 / (a as f32).sqrt();

        let mut attn_p = vec![0.0f32; s * s];
        for i in 0..s {
            let qi = &q[i * a..(i + 1) * a];
            let row = &mut attn_p[i * s..(i + 1) * s];
            let mut max_v = f32::NEG_INFINITY;
            for j in 0..s {
                let kj = &k[j * a..(j + 1) * a];
                let mut dot = 0.0f32;
                for c in 0..a {
                    dot += qi[c] * kj[c];
                }
                let sc = dot * scale;
                row[j] = sc;
                if sc > max_v {
                    max_v = sc;
                }
            }
            let mut sum = 0.0f32;
            for v in row.iter_mut() {
                *v = (*v - max_v).exp();
                sum += *v;
            }
            let inv = 1.0 / sum;
            for v in row.iter_mut() {
                *v *= inv;
            }
        }

        let mut ctx = vec![0.0f32; s * d];
        for i in 0..s {
            let prow = &attn_p[i * s..(i + 1) * s];
            let crow = &mut ctx[i * d..(i + 1) * d];
            for j in 0..s {
                let p = prow[j];
                let vj = &va[j * d..(j + 1) * d];
                for c in 0..d {
                    crow[c] += p * vj[c];
                }
            }
        }
        let attn_out = linear_fwd(&ctx, s, d, &self.wo.w, Some(&self.bo.w), d);
        let r4: Vec<f32> = h3.iter().zip(&attn_out).map(|(&x, &y)| x + y).collect();
        let (h4, ln4_c) = ln_fwd(&r4, s, d, &self.ln4_g.w, &self.ln4_b.w);

        // 5. FFN + Classifier Head
        let f_pre = linear_fwd(&h4, s, d, &self.ffn_w.w, Some(&self.ffn_b.w), d);
        let f_act: Vec<f32> = f_pre.iter().map(|&v| v.max(0.0)).collect();
        let logits = linear_fwd(&f_act, s, d, &self.cls_w.w, Some(&self.cls_b.w), l);

        // Weighted Cross-Entropy Loss & dLogits (class weight > 1 on entity tags balances O dominance!)
        let mut loss = 0.0f32;
        let mut d_logits = vec![0.0f32; s * l];
        let norm = inv_batch / (s as f32);
        for ti in 0..s {
            let row = &logits[ti * l..(ti + 1) * l];
            let y = sample.labels[ti];
            let weight = if y == 0 { 1.0f32 } else { 2.5f32 };
            let mut max_v = f32::NEG_INFINITY;
            for &v in row {
                if v > max_v {
                    max_v = v;
                }
            }
            let mut probs = [0.0f32; NUM_LABELS];
            let mut sum = 0.0f32;
            for c in 0..l {
                probs[c] = (row[c] - max_v).exp();
                sum += probs[c];
            }
            for p in &mut probs {
                *p /= sum;
            }
            loss -= weight * probs[y].max(1e-12).ln() / (s as f32);
            for c in 0..l {
                let target = if c == y { 1.0 } else { 0.0 };
                d_logits[ti * l + c] = (probs[c] - target) * weight * norm;
            }
        }

        // Backward: Classifier & FFN
        let d_f_act = linear_bwd(
            &f_act,
            &d_logits,
            s,
            d,
            l,
            &self.cls_w.w,
            &mut self.cls_w.g,
            Some(&mut self.cls_b.g),
        );
        let d_f_pre: Vec<f32> = d_f_act
            .iter()
            .zip(&f_pre)
            .map(|(&g, &u)| if u > 0.0 { g } else { 0.0 })
            .collect();
        let d_h4 = linear_bwd(
            &h4,
            &d_f_pre,
            s,
            d,
            d,
            &self.ffn_w.w,
            &mut self.ffn_w.g,
            Some(&mut self.ffn_b.g),
        );

        // Backward: Block 4 (Self-Attention + LN4)
        let d_r4 = ln_bwd(
            &d_h4,
            &ln4_c,
            s,
            d,
            &self.ln4_g.w,
            &mut self.ln4_g.g,
            &mut self.ln4_b.g,
        );
        let d_ctx = linear_bwd(
            &ctx,
            &d_r4,
            s,
            d,
            d,
            &self.wo.w,
            &mut self.wo.g,
            Some(&mut self.bo.g),
        );
        let mut d_attn_p = vec![0.0f32; s * s];
        let mut d_va = vec![0.0f32; s * d];
        for i in 0..s {
            let dci = &d_ctx[i * d..(i + 1) * d];
            let prow = &attn_p[i * s..(i + 1) * s];
            for j in 0..s {
                let vj = &va[j * d..(j + 1) * d];
                let mut dot = 0.0f32;
                for c in 0..d {
                    dot += dci[c] * vj[c];
                    d_va[j * d + c] += prow[j] * dci[c];
                }
                d_attn_p[i * s + j] = dot;
            }
        }
        let mut d_scores = vec![0.0f32; s * s];
        for i in 0..s {
            let prow = &attn_p[i * s..(i + 1) * s];
            let dprow = &d_attn_p[i * s..(i + 1) * s];
            let mut sum_pd = 0.0f32;
            for j in 0..s {
                sum_pd += prow[j] * dprow[j];
            }
            for j in 0..s {
                d_scores[i * s + j] = prow[j] * (dprow[j] - sum_pd) * scale;
            }
        }
        let mut d_q = vec![0.0f32; s * a];
        let mut d_k = vec![0.0f32; s * a];
        for i in 0..s {
            for j in 0..s {
                let ds = d_scores[i * s + j];
                for c in 0..a {
                    d_q[i * a + c] += ds * k[j * a + c];
                    d_k[j * a + c] += ds * q[i * a + c];
                }
            }
        }
        let d_h3_q = linear_bwd(&h3, &d_q, s, d, a, &self.wq.w, &mut self.wq.g, None);
        let d_h3_k = linear_bwd(&h3, &d_k, s, d, a, &self.wk.w, &mut self.wk.g, None);
        let d_h3_v = linear_bwd(&h3, &d_va, s, d, d, &self.wv.w, &mut self.wv.g, None);
        let mut d_h3 = vec![0.0f32; s * d];
        for idx in 0..s * d {
            d_h3[idx] = d_r4[idx] + d_h3_q[idx] + d_h3_k[idx] + d_h3_v[idx];
        }

        // Backward: Block 3 (Dilated Conv1D + LN3)
        let d_r3 = ln_bwd(
            &d_h3,
            &ln3_c,
            s,
            d,
            &self.ln3_g.w,
            &mut self.ln3_g.g,
            &mut self.ln3_b.g,
        );
        let d_u3: Vec<f32> = d_r3
            .iter()
            .zip(&u3)
            .map(|(&g, &u)| if u > 0.0 { g } else { 0.0 })
            .collect();
        let mut d_h2 = conv1d_seq_bwd(
            &h2,
            &d_u3,
            s,
            d,
            &self.c3_w.w,
            &mut self.c3_w.g,
            &mut self.c3_b.g,
            5,
            4,
            2,
        );
        for idx in 0..s * d {
            d_h2[idx] += d_r3[idx];
        }

        // Backward: Block 2 (Conv1D k=5 + LN2)
        let d_r2 = ln_bwd(
            &d_h2,
            &ln2_c,
            s,
            d,
            &self.ln2_g.w,
            &mut self.ln2_g.g,
            &mut self.ln2_b.g,
        );
        let d_u2: Vec<f32> = d_r2
            .iter()
            .zip(&u2)
            .map(|(&g, &u)| if u > 0.0 { g } else { 0.0 })
            .collect();
        let mut d_h1 = conv1d_seq_bwd(
            &h1,
            &d_u2,
            s,
            d,
            &self.c2_w.w,
            &mut self.c2_w.g,
            &mut self.c2_b.g,
            5,
            2,
            1,
        );
        for idx in 0..s * d {
            d_h1[idx] += d_r2[idx];
        }

        // Backward: Block 1 (Conv1D k=3 + LN1)
        let d_r1 = ln_bwd(
            &d_h1,
            &ln1_c,
            s,
            d,
            &self.ln1_g.w,
            &mut self.ln1_g.g,
            &mut self.ln1_b.g,
        );
        let d_u1: Vec<f32> = d_r1
            .iter()
            .zip(&u1)
            .map(|(&g, &u)| if u > 0.0 { g } else { 0.0 })
            .collect();
        let mut d_h0 = conv1d_seq_bwd(
            &h0,
            &d_u1,
            s,
            d,
            &self.c1_w.w,
            &mut self.c1_w.g,
            &mut self.c1_b.g,
            3,
            1,
            1,
        );
        for idx in 0..s * d {
            d_h0[idx] += d_r1[idx];
        }

        // Backward: Scatter-add into Embedding gradients
        for (ti, &id) in sample.ids.iter().enumerate() {
            let dst = &mut self.emb.g[id * d..(id + 1) * d];
            let src = &d_h0[ti * d..(ti + 1) * d];
            for j in 0..d {
                dst[j] += src[j];
            }
        }

        loss
    }
}

fn linear_fwd(
    x: &[f32],
    s: usize,
    in_d: usize,
    w: &[f32],
    b: Option<&[f32]>,
    out_d: usize,
) -> Vec<f32> {
    let mut out = vec![0.0f32; s * out_d];
    for i in 0..s {
        let x_row = &x[i * in_d..(i + 1) * in_d];
        let o_row = &mut out[i * out_d..(i + 1) * out_d];
        if let Some(bv) = b {
            o_row.copy_from_slice(bv);
        }
        for ic in 0..in_d {
            let xv = x_row[ic];
            let w_row = &w[ic * out_d..(ic + 1) * out_d];
            for oc in 0..out_d {
                o_row[oc] += xv * w_row[oc];
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn linear_bwd(
    x: &[f32],
    dy: &[f32],
    s: usize,
    in_d: usize,
    out_d: usize,
    w: &[f32],
    dw: &mut [f32],
    mut db: Option<&mut [f32]>,
) -> Vec<f32> {
    let mut dx = vec![0.0f32; s * in_d];
    for i in 0..s {
        let x_row = &x[i * in_d..(i + 1) * in_d];
        let dy_row = &dy[i * out_d..(i + 1) * out_d];
        let dx_row = &mut dx[i * in_d..(i + 1) * in_d];
        if let Some(db_slice) = db.as_deref_mut() {
            for oc in 0..out_d {
                db_slice[oc] += dy_row[oc];
            }
        }
        for ic in 0..in_d {
            let xv = x_row[ic];
            let w_row = &w[ic * out_d..(ic + 1) * out_d];
            let dw_row = &mut dw[ic * out_d..(ic + 1) * out_d];
            let mut sum = 0.0f32;
            for oc in 0..out_d {
                let g = dy_row[oc];
                dw_row[oc] += xv * g;
                sum += g * w_row[oc];
            }
            dx_row[ic] = sum;
        }
    }
    dx
}

/// Sequence-major `[S, D]` 1D convolution using cache-contiguous `[K, D_ic, D_oc]` weights.
#[allow(clippy::too_many_arguments)]
fn conv1d_seq_fwd(
    x: &[f32],
    s: usize,
    d: usize,
    w: &[f32],
    b: &[f32],
    k: usize,
    pad: usize,
    dil: usize,
) -> Vec<f32> {
    let mut out = vec![0.0f32; s * d];
    for ti in 0..s {
        let o_row = &mut out[ti * d..(ti + 1) * d];
        o_row.copy_from_slice(b);
        for ki in 0..k {
            let pos = ti as isize + (ki * dil) as isize - pad as isize;
            if pos >= 0 && (pos as usize) < s {
                let p = pos as usize;
                let x_row = &x[p * d..(p + 1) * d];
                let w_k = &w[ki * d * d..(ki + 1) * d * d];
                for ic in 0..d {
                    let xv = x_row[ic];
                    let w_row = &w_k[ic * d..(ic + 1) * d];
                    for oc in 0..d {
                        o_row[oc] += xv * w_row[oc];
                    }
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn conv1d_seq_bwd(
    x: &[f32],
    du: &[f32],
    s: usize,
    d: usize,
    w: &[f32],
    dw: &mut [f32],
    db: &mut [f32],
    k: usize,
    pad: usize,
    dil: usize,
) -> Vec<f32> {
    let mut dx = vec![0.0f32; s * d];
    for ti in 0..s {
        let du_row = &du[ti * d..(ti + 1) * d];
        for oc in 0..d {
            db[oc] += du_row[oc];
        }
        for ki in 0..k {
            let pos = ti as isize + (ki * dil) as isize - pad as isize;
            if pos >= 0 && (pos as usize) < s {
                let p = pos as usize;
                let x_row = &x[p * d..(p + 1) * d];
                let dx_row = &mut dx[p * d..(p + 1) * d];
                let w_k = &w[ki * d * d..(ki + 1) * d * d];
                let dw_k = &mut dw[ki * d * d..(ki + 1) * d * d];
                for ic in 0..d {
                    let xv = x_row[ic];
                    let w_row = &w_k[ic * d..(ic + 1) * d];
                    let dw_row = &mut dw_k[ic * d..(ic + 1) * d];
                    let mut sum = 0.0f32;
                    for oc in 0..d {
                        let g = du_row[oc];
                        dw_row[oc] += xv * g;
                        sum += g * w_row[oc];
                    }
                    dx_row[ic] += sum;
                }
            }
        }
    }
    dx
}

fn transpose_conv_k_ic_oc_to_onnx(w: &[f32], k: usize, d: usize) -> Vec<f32> {
    let mut onnx_w = vec![0.0f32; d * d * k];
    for ki in 0..k {
        for ic in 0..d {
            for oc in 0..d {
                onnx_w[(oc * d + ic) * k + ki] = w[(ki * d + ic) * d + oc];
            }
        }
    }
    onnx_w
}

fn ln_fwd(x: &[f32], s: usize, d: usize, gamma: &[f32], beta: &[f32]) -> (Vec<f32>, LnCache) {
    let mut out = vec![0.0f32; s * d];
    let mut x_hat = vec![0.0f32; s * d];
    let mut inv_std = vec![0.0f32; s];
    let inv_d = 1.0 / (d as f32);
    for ti in 0..s {
        let row = &x[ti * d..(ti + 1) * d];
        let mean = row.iter().copied().sum::<f32>() * inv_d;
        let mut var = 0.0f32;
        for &v in row {
            let diff = v - mean;
            var += diff * diff;
        }
        var *= inv_d;
        let istd = 1.0 / (var + 1e-5).sqrt();
        inv_std[ti] = istd;
        for c in 0..d {
            let xh = (row[c] - mean) * istd;
            x_hat[ti * d + c] = xh;
            out[ti * d + c] = xh * gamma[c] + beta[c];
        }
    }
    (out, LnCache { x_hat, inv_std })
}

fn ln_bwd(
    dy: &[f32],
    cache: &LnCache,
    s: usize,
    d: usize,
    gamma: &[f32],
    dgamma: &mut [f32],
    dbeta: &mut [f32],
) -> Vec<f32> {
    let mut dx = vec![0.0f32; s * d];
    let df = d as f32;
    for ti in 0..s {
        let dy_row = &dy[ti * d..(ti + 1) * d];
        let xh_row = &cache.x_hat[ti * d..(ti + 1) * d];
        let istd = cache.inv_std[ti];
        let mut sum_dxh = 0.0f32;
        let mut sum_dxh_xh = 0.0f32;
        let mut dxh = [0.0f32; HIDDEN_DIM];
        for c in 0..d {
            dgamma[c] += dy_row[c] * xh_row[c];
            dbeta[c] += dy_row[c];
            dxh[c] = dy_row[c] * gamma[c];
            sum_dxh += dxh[c];
            sum_dxh_xh += dxh[c] * xh_row[c];
        }
        let factor = istd / df;
        for c in 0..d {
            dx[ti * d + c] = factor * (df * dxh[c] - sum_dxh - xh_row[c] * sum_dxh_xh);
        }
    }
    dx
}

// ---------------------------------------------------------------------------
// Per-Channel INT8 Quantization & Official ONNX Opset-17 Graph Serialization
// ---------------------------------------------------------------------------

fn quantize_per_channel_int8(
    weights: &[f32],
    shape: &[usize],
    axis: usize,
    base_name: &str,
) -> (TensorProto, TensorProto, TensorProto) {
    let ch = shape[axis];
    let inner: usize = shape[axis + 1..].iter().product();
    let mut max_abs = vec![0.0f32; ch];
    for (idx, &v) in weights.iter().enumerate() {
        let c = (idx / inner) % ch;
        let av = v.abs();
        if av > max_abs[c] {
            max_abs[c] = av;
        }
    }
    let scales: Vec<f32> = max_abs
        .iter()
        .map(|&m| if m < 1e-8 { 1e-4 } else { m / 127.0 })
        .collect();
    let mut q_raw = Vec::with_capacity(weights.len());
    for (idx, &v) in weights.iter().enumerate() {
        let c = (idx / inner) % ch;
        let q = (v / scales[c]).round_ties_even().clamp(-127.0, 127.0) as i8;
        q_raw.push(q as u8);
    }

    let w_q = TensorProto {
        name: format!("{base_name}_q"),
        dims: shape.to_vec(),
        data_type: DataType::Int8,
        float_data: Vec::new(),
        int32_data: Vec::new(),
        int64_data: Vec::new(),
        double_data: Vec::new(),
        raw_data: q_raw,
    };
    let w_scale = f32_tensor(&format!("{base_name}_scale"), &[ch], &scales);
    let w_zp = TensorProto {
        name: format!("{base_name}_zp"),
        dims: vec![ch],
        data_type: DataType::Int8,
        float_data: Vec::new(),
        int32_data: Vec::new(),
        int64_data: Vec::new(),
        double_data: Vec::new(),
        raw_data: vec![0u8; ch],
    };
    (w_q, w_scale, w_zp)
}

/// Quantizes a 2D weight matrix `[K, N]` to `UINT8` with scalar scale & zero_point for `MatMulInteger`.
fn quantize_matrix_u8_scalar(
    weights: &[f32],
    shape: &[usize],
    base_name: &str,
) -> (TensorProto, TensorProto, TensorProto) {
    let mut min_v = 0.0f32;
    let mut max_v = 0.0f32;
    for &v in weights {
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
    }
    let scale = if (max_v - min_v) < 1e-8 {
        1e-4
    } else {
        (max_v - min_v) / 255.0
    };
    let zp = ((-min_v / scale).round_ties_even() as i32).clamp(0, 255) as u8;
    let mut q_raw = Vec::with_capacity(weights.len());
    for &v in weights {
        let q = ((v / scale).round_ties_even() as i32 + i32::from(zp)).clamp(0, 255) as u8;
        q_raw.push(q);
    }
    let w_q = TensorProto {
        name: format!("{base_name}_u8"),
        dims: shape.to_vec(),
        data_type: DataType::Uint8,
        float_data: Vec::new(),
        int32_data: Vec::new(),
        int64_data: Vec::new(),
        double_data: Vec::new(),
        raw_data: q_raw,
    };
    let w_scale = f32_tensor(&format!("{base_name}_scale"), &[], &[scale]);
    let w_zp = TensorProto {
        name: format!("{base_name}_zp"),
        dims: Vec::new(),
        data_type: DataType::Uint8,
        float_data: Vec::new(),
        int32_data: vec![i32::from(zp)],
        int64_data: Vec::new(),
        double_data: Vec::new(),
        raw_data: Vec::new(),
    };
    (w_q, w_scale, w_zp)
}

fn f32_tensor(name: &str, dims: &[usize], values: &[f32]) -> TensorProto {
    let mut raw = Vec::with_capacity(values.len() * 4);
    for &v in values {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    TensorProto {
        name: name.to_owned(),
        dims: dims.to_vec(),
        data_type: DataType::Float,
        float_data: Vec::new(),
        int32_data: Vec::new(),
        int64_data: Vec::new(),
        double_data: Vec::new(),
        raw_data: raw,
    }
}

fn i64_tensor(name: &str, dims: &[usize], values: &[i64]) -> TensorProto {
    let mut raw = Vec::with_capacity(values.len() * 8);
    for &v in values {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    TensorProto {
        name: name.to_owned(),
        dims: dims.to_vec(),
        data_type: DataType::Int64,
        float_data: Vec::new(),
        int32_data: Vec::new(),
        int64_data: Vec::new(),
        double_data: Vec::new(),
        raw_data: raw,
    }
}

fn make_attr_int(name: &str, val: i64) -> AttributeProto {
    AttributeProto {
        name: name.to_owned(),
        attr_type: 2,
        f: 0.0,
        i: val,
        s: Vec::new(),
        t: None,
        floats: Vec::new(),
        ints: Vec::new(),
        strings: Vec::new(),
    }
}

fn make_attr_float(name: &str, val: f32) -> AttributeProto {
    AttributeProto {
        name: name.to_owned(),
        attr_type: 1,
        f: val,
        i: 0,
        s: Vec::new(),
        t: None,
        floats: Vec::new(),
        ints: Vec::new(),
        strings: Vec::new(),
    }
}

fn make_attr_ints(name: &str, vals: &[i64]) -> AttributeProto {
    AttributeProto {
        name: name.to_owned(),
        attr_type: 7,
        f: 0.0,
        i: 0,
        s: Vec::new(),
        t: None,
        floats: Vec::new(),
        ints: vals.to_vec(),
        strings: Vec::new(),
    }
}

fn make_node(
    op_type: &str,
    inputs: &[&str],
    outputs: &[&str],
    attributes: Vec<AttributeProto>,
) -> NodeProto {
    NodeProto {
        inputs: inputs.iter().map(|s| (*s).to_owned()).collect(),
        outputs: outputs.iter().map(|s| (*s).to_owned()).collect(),
        name: String::new(),
        op_type: op_type.to_owned(),
        domain: String::new(),
        attributes,
    }
}

fn export_int8_onnx_model(net: &NerTrainableNet) -> Vec<u8> {
    let d = HIDDEN_DIM;
    let a = ATTN_DIM;
    let l = NUM_LABELS;
    let v = net.vocab_size;

    let mut inits = Vec::new();
    let mut nodes = Vec::new();

    let add_dequant = |inits: &mut Vec<TensorProto>,
                       nodes: &mut Vec<NodeProto>,
                       weights: &[f32],
                       shape: &[usize],
                       axis: usize,
                       name: &str| {
        let (wq, ws, wz) = quantize_per_channel_int8(weights, shape, axis, name);
        let qn = wq.name.clone();
        let sn = ws.name.clone();
        let zn = wz.name.clone();
        inits.extend([wq, ws, wz]);
        nodes.push(make_node(
            "DequantizeLinear",
            &[&qn, &sn, &zn],
            &[name],
            vec![make_attr_int("axis", axis as i64)],
        ));
    };

    // INT8 Quantized Embeddings & Gather
    add_dequant(&mut inits, &mut nodes, &net.emb.w, &[v, d], 1, "emb_w");
    nodes.push(make_node(
        "Gather",
        &["emb_w", "input_ids"],
        &["x0_raw"],
        vec![make_attr_int("axis", 0)],
    ));

    // Attention mask normalization: mask_f [1, S], mask_3d [1, S, 1]
    inits.push(i64_tensor("axes_2", &[1], &[2]));
    inits.push(i64_tensor("axes_1", &[1], &[1]));
    nodes.push(make_node(
        "Cast",
        &["attention_mask"],
        &["mask_f"],
        vec![make_attr_int("to", i64::from(DataType::Float.to_i32()))],
    ));
    nodes.push(make_node(
        "Unsqueeze",
        &["mask_f", "axes_2"],
        &["mask_3d"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Mul",
        &["x0_raw", "mask_3d"],
        &["x0"],
        Vec::new(),
    ));

    // Helper for Conv1D + ReLU + Residual + LayerNorm + Mask blocks
    struct ConvBlockSpec<'a> {
        tag: &'a str,
        cw: &'a [f32],
        cb: &'a [f32],
        lg: &'a [f32],
        lb: &'a [f32],
        k: usize,
        pad: i64,
        dil: i64,
        xin: &'a str,
        xout: &'a str,
    }
    let conv_specs = [
        ConvBlockSpec {
            tag: "b1",
            cw: &net.c1_w.w,
            cb: &net.c1_b.w,
            lg: &net.ln1_g.w,
            lb: &net.ln1_b.w,
            k: 3,
            pad: 1,
            dil: 1,
            xin: "x0",
            xout: "x1",
        },
        ConvBlockSpec {
            tag: "b2",
            cw: &net.c2_w.w,
            cb: &net.c2_b.w,
            lg: &net.ln2_g.w,
            lb: &net.ln2_b.w,
            k: 5,
            pad: 2,
            dil: 1,
            xin: "x1",
            xout: "x2",
        },
        ConvBlockSpec {
            tag: "b3",
            cw: &net.c3_w.w,
            cb: &net.c3_b.w,
            lg: &net.ln3_g.w,
            lb: &net.ln3_b.w,
            k: 5,
            pad: 4,
            dil: 2,
            xin: "x2",
            xout: "x3",
        },
    ];

    for ConvBlockSpec {
        tag,
        cw,
        cb,
        lg,
        lb,
        k,
        pad,
        dil,
        xin,
        xout,
    } in conv_specs
    {
        let cw_onnx = transpose_conv_k_ic_oc_to_onnx(cw, k, d);
        let cw_name = format!("{tag}_cw");
        let cb_name = format!("{tag}_cb");
        let lg_name = format!("{tag}_lg");
        let lb_name = format!("{tag}_lb");
        add_dequant(&mut inits, &mut nodes, &cw_onnx, &[d, d, k], 0, &cw_name);
        inits.push(f32_tensor(&cb_name, &[d], cb));
        inits.push(f32_tensor(&lg_name, &[d], lg));
        inits.push(f32_tensor(&lb_name, &[d], lb));

        let t_in = format!("{tag}_tin");
        let conv_out = format!("{tag}_conv");
        let act_out = format!("{tag}_act");
        let t_out = format!("{tag}_tout");
        let res_out = format!("{tag}_res");
        let ln_out = format!("{tag}_ln");

        nodes.push(make_node(
            "Transpose",
            &[xin],
            &[&t_in],
            vec![make_attr_ints("perm", &[0, 2, 1])],
        ));
        nodes.push(make_node(
            "Conv",
            &[&t_in, &cw_name, &cb_name],
            &[&conv_out],
            vec![
                make_attr_ints("kernel_shape", &[k as i64]),
                make_attr_ints("pads", &[pad, pad]),
                make_attr_ints("strides", &[1]),
                make_attr_ints("dilations", &[dil]),
            ],
        ));
        nodes.push(make_node("Relu", &[&conv_out], &[&act_out], Vec::new()));
        nodes.push(make_node(
            "Transpose",
            &[&act_out],
            &[&t_out],
            vec![make_attr_ints("perm", &[0, 2, 1])],
        ));
        nodes.push(make_node("Add", &[xin, &t_out], &[&res_out], Vec::new()));
        nodes.push(make_node(
            "LayerNormalization",
            &[&res_out, &lg_name, &lb_name],
            &[&ln_out],
            vec![make_attr_int("axis", -1), make_attr_float("epsilon", 1e-5)],
        ));
        nodes.push(make_node("Mul", &[&ln_out, "mask_3d"], &[xout], Vec::new()));
    }

    // Block 4: Scaled Dot-Product Self-Attention (INT8 projections)
    add_dequant(&mut inits, &mut nodes, &net.wq.w, &[d, a], 1, "wq");
    add_dequant(&mut inits, &mut nodes, &net.wk.w, &[d, a], 1, "wk");
    add_dequant(&mut inits, &mut nodes, &net.wv.w, &[d, d], 1, "wv");
    add_dequant(&mut inits, &mut nodes, &net.wo.w, &[d, d], 1, "wo");
    inits.push(f32_tensor("bo", &[d], &net.bo.w));
    inits.push(f32_tensor("ln4_g", &[d], &net.ln4_g.w));
    inits.push(f32_tensor("ln4_b", &[d], &net.ln4_b.w));
    inits.push(f32_tensor("attn_scale", &[], &[1.0 / (a as f32).sqrt()]));
    inits.push(f32_tensor("one_f", &[], &[1.0]));
    inits.push(f32_tensor("neg_inf_f", &[], &[-10_000.0]));

    nodes.push(make_node("MatMul", &["x3", "wq"], &["q"], Vec::new()));
    nodes.push(make_node("MatMul", &["x3", "wk"], &["k"], Vec::new()));
    nodes.push(make_node("MatMul", &["x3", "wv"], &["va"], Vec::new()));
    nodes.push(make_node(
        "Transpose",
        &["k"],
        &["kt"],
        vec![make_attr_ints("perm", &[0, 2, 1])],
    ));
    nodes.push(make_node("MatMul", &["q", "kt"], &["qk"], Vec::new()));
    nodes.push(make_node(
        "Mul",
        &["qk", "attn_scale"],
        &["qk_scaled"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Unsqueeze",
        &["mask_f", "axes_1"],
        &["mask_1s"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Sub",
        &["one_f", "mask_1s"],
        &["mask_inv"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Mul",
        &["mask_inv", "neg_inf_f"],
        &["mask_bias"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Add",
        &["qk_scaled", "mask_bias"],
        &["qk_masked"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Softmax",
        &["qk_masked"],
        &["attn_probs"],
        vec![make_attr_int("axis", -1)],
    ));
    nodes.push(make_node(
        "MatMul",
        &["attn_probs", "va"],
        &["attn_ctx"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "MatMul",
        &["attn_ctx", "wo"],
        &["attn_mm"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Add",
        &["attn_mm", "bo"],
        &["attn_out"],
        Vec::new(),
    ));
    nodes.push(make_node("Add", &["x3", "attn_out"], &["r4"], Vec::new()));
    nodes.push(make_node(
        "LayerNormalization",
        &["r4", "ln4_g", "ln4_b"],
        &["x4"],
        vec![make_attr_int("axis", -1), make_attr_float("epsilon", 1e-5)],
    ));

    // Block 5: True Runtime Dynamic INT8 Quantized FFN (`DynamicQuantizeLinear` + 2D `MatMulInteger`)
    let (ffn_u8, ffn_scale, ffn_zp) = quantize_matrix_u8_scalar(&net.ffn_w.w, &[d, d], "ffn_w");
    inits.extend([ffn_u8, ffn_scale, ffn_zp]);
    inits.push(f32_tensor("ffn_b", &[d], &net.ffn_b.w));
    inits.push(i64_tensor("shape_2d", &[2], &[-1, d as i64]));
    inits.push(i64_tensor("shape_3d", &[3], &[1, -1, d as i64]));

    nodes.push(make_node(
        "Reshape",
        &["x4", "shape_2d"],
        &["x4_2d"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "DynamicQuantizeLinear",
        &["x4_2d"],
        &["x4_u8", "x4_scale", "x4_zp"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "MatMulInteger",
        &["x4_u8", "ffn_w_u8", "x4_zp", "ffn_w_zp"],
        &["ffn_i32"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Cast",
        &["ffn_i32"],
        &["ffn_f32"],
        vec![make_attr_int("to", i64::from(DataType::Float.to_i32()))],
    ));
    nodes.push(make_node(
        "Mul",
        &["x4_scale", "ffn_w_scale"],
        &["ffn_comb_scale"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Mul",
        &["ffn_f32", "ffn_comb_scale"],
        &["ffn_scaled_2d"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Reshape",
        &["ffn_scaled_2d", "shape_3d"],
        &["ffn_scaled"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Add",
        &["ffn_scaled", "ffn_b"],
        &["ffn_lin"],
        Vec::new(),
    ));
    nodes.push(make_node("Relu", &["ffn_lin"], &["ffn_act"], Vec::new()));

    // Output Classifier Head [1, S, L]
    add_dequant(&mut inits, &mut nodes, &net.cls_w.w, &[d, l], 1, "cls_w");
    inits.push(f32_tensor("cls_b", &[l], &net.cls_b.w));
    nodes.push(make_node(
        "MatMul",
        &["ffn_act", "cls_w"],
        &["cls_mm"],
        Vec::new(),
    ));
    nodes.push(make_node(
        "Add",
        &["cls_mm", "cls_b"],
        &["logits"],
        Vec::new(),
    ));

    let mut metadata_props = BTreeMap::new();
    metadata_props.insert(
        "model_type".to_owned(),
        "localshield-multilingual-conv-attn-ner-int8".to_owned(),
    );
    metadata_props.insert("languages".to_owned(), "de,en".to_owned());
    metadata_props.insert("license".to_owned(), "MIT".to_owned());
    metadata_props.insert("synthetic_training_only".to_owned(), "true".to_owned());
    metadata_props.insert(
        "id2label".to_owned(),
        r#"{"0":"O","1":"B-PER","2":"I-PER","3":"B-ORG","4":"I-ORG","5":"B-LOC","6":"I-LOC"}"#
            .to_owned(),
    );

    let graph = GraphProto {
        name: "localshield_multilingual_ner_int8".to_owned(),
        nodes,
        initializers: inits,
        inputs: vec![
            ValueInfoProto {
                name: "input_ids".to_owned(),
                elem_type: Some(DataType::Int64),
                dims: vec![ShapeDim::Fixed(1), ShapeDim::Dynamic("seq_len".to_owned())],
            },
            ValueInfoProto {
                name: "attention_mask".to_owned(),
                elem_type: Some(DataType::Int64),
                dims: vec![ShapeDim::Fixed(1), ShapeDim::Dynamic("seq_len".to_owned())],
            },
        ],
        outputs: vec![ValueInfoProto {
            name: "logits".to_owned(),
            elem_type: Some(DataType::Float),
            dims: vec![
                ShapeDim::Fixed(1),
                ShapeDim::Dynamic("seq_len".to_owned()),
                ShapeDim::Fixed(l as i64),
            ],
        }],
    };

    let model = ModelProto {
        ir_version: 8,
        producer_name: "localshield-ner-builder".to_owned(),
        opset_imports: vec![OpsetIdProto {
            domain: String::new(),
            version: 17,
        }],
        graph: Some(graph),
        metadata_props,
    };

    encode_model_proto(&model)
}

/// Trains the multilingual INT8 ONNX NER model on 100% synthetic DE/EN examples
/// and returns `(onnx_bytes, tokenizer_json)`.
pub(crate) fn train_and_export_multilingual_ner() -> Result<(Vec<u8>, String), &'static str> {
    let vocab = build_multilingual_vocab();
    let tokenizer_json = WordPieceTokenizer::to_json_string(&vocab, false)?;
    let tokenizer = WordPieceTokenizer::from_json_str(&tokenizer_json)?;

    let mut rng = Rng::new(0x2026_1222_5032_0002);
    let num_samples = 4_500usize;
    let mut dataset = Vec::with_capacity(num_samples);
    for idx in 0..num_samples {
        let segs = generate_training_example(&mut rng, idx);
        if let Some(enc) = encode_annotated_sample(&tokenizer, &segs, 160) {
            dataset.push(enc);
        }
    }

    let mut net = NerTrainableNet::new(tokenizer.vocab_size(), &mut rng);
    let batch_size = 8usize;
    let epochs = 7usize;
    let mut order: Vec<usize> = (0..dataset.len()).collect();
    let mut global_step = 0u32;
    let mut touched = Vec::with_capacity(512);
    let mut touched_seen = vec![false; tokenizer.vocab_size()];

    for epoch in 0..epochs {
        // Fisher-Yates shuffle
        for i in (1..order.len()).rev() {
            let j = rng.usize_below(i + 1);
            order.swap(i, j);
        }
        let lr = match epoch {
            0..=1 => 3.5e-3,
            2..=3 => 1.5e-3,
            4 => 6.0e-4,
            _ => 2.5e-4,
        };
        let mut epoch_loss = 0.0f32;

        for chunk in order.chunks(batch_size) {
            net.zero_grad();
            touched.clear();
            let inv_b = 1.0 / (chunk.len() as f32);
            for &sample_idx in chunk {
                let sample = &dataset[sample_idx];
                epoch_loss += net.forward_backward(sample, inv_b) * inv_b;
                for &tok in &sample.ids {
                    if !touched_seen[tok] {
                        touched_seen[tok] = true;
                        touched.push(tok);
                    }
                }
            }
            for &tok in &touched {
                touched_seen[tok] = false;
            }
            global_step += 1;
            net.step_all(&touched, global_step, lr);
        }
        println!(
            "epoch {}/{epochs}: avg_loss={:.4}",
            epoch + 1,
            epoch_loss / ((order.len() / batch_size) as f32)
        );
    }

    let onnx_bytes = export_int8_onnx_model(&net);
    Ok((onnx_bytes, tokenizer_json))
}
