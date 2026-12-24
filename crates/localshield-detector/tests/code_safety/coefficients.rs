//! Synthetic decimal formatting tables. Independent reference values generated
//! with unbounded Python integers for i = 0..11 and n = 5**(i * step).
//! Positive: (n << 125) >> n.bit_length().
//! Reciprocal: (1 << (124 + n.bit_length())) // n + 1.
use super::*;

const FULL: [u128; 12] = [
    21267647932558653966460912964485513216,
    26584559915698317458076141205606891520,
    33230699894622896822595176507008614400,
    41538374868278621028243970633760768000,
    25961484292674138142652481646100480000,
    32451855365842672678315602057625600000,
    40564819207303340847894502572032000000,
    25353012004564588029934064107520000000,
    31691265005705735037417580134400000000,
    39614081257132168796771975168000000000,
    24758800785707605497982484480000000000,
    30948500982134506872478105600000000000,
];

const RECIPROCAL: [u128; 12] = [
    42535295865117307932921825928971026433,
    34028236692093846346337460743176821146,
    27222589353675077077069968594541456917,
    21778071482940061661655974875633165534,
    34844914372704098658649559801013064854,
    27875931498163278926919647840810451883,
    22300745198530623141535718272648361506,
    35681192317648997026457149236237378410,
    28544953854119197621165719388989902728,
    22835963083295358096932575511191922183,
    36537540933272572955092120817907075492,
    29230032746618058364073696654325660394,
];

const SPARSE: [u128; 12] = [
    21267647932558653966460912964485513216,
    27487790694400000000000000000000000000,
    35527136788005009293556213378906250000,
    22958874039497802890014385492621985894,
    29673649205499371085853882092381116106,
    38352292697638488696060718398330278460,
    24784588255035636946035396053032651824,
    32033329522929614790873363442183623931,
    41402108026390475843897339222404362576,
    26755485217387732418856117030531260163,
    34580654142612908317734261906209269168,
    22347223965758546513581938112200280331,
];

const SPARSE_RECIPROCAL: [u128; 12] = [
    42535295865117307932921825928971026433,
    32910091146424120843099383651147010100,
    25462949704181076078355571105117227014,
    39402006196394479212279040100143613806,
    30485825686679611634585910447198889705,
    23587265155134633451509716131176680569,
    36499524940977561749129372845602330600,
    28240139587082174969491088422046278634,
    21849749693660706485304858347835417550,
    33810849992682575766549746234657062818,
    26159878105133479515342408424316450454,
    40480450661462123670499069343783461410,
];

fn unverified(words: &[String]) -> Vec<(&'static str, &str)> {
    words
        .iter()
        .filter(|word| {
            if !(13..=19).contains(&word.len()) {
                return false;
            }
            let sum: u32 = word
                .bytes()
                .rev()
                .enumerate()
                .map(|(i, b)| {
                    let digit = u32::from(b - b'0') * if i % 2 == 0 { 1 } else { 2 };
                    digit % 10 + digit / 10
                })
                .sum();
            sum % 10 == 0
        })
        .map(|word| ("KREDITKARTE", word.as_str()))
        .collect()
}

fn rows(words: &[String]) -> String {
    words
        .chunks_exact(2)
        .map(|p| format!("({}, {}),", p[0], p[1]))
        .collect::<Vec<_>>()
        .join("\n  ")
}

#[test]
fn scaled_decimal_formatting_constants_require_every_digit_and_the_declared_length() {
    let mut m = Matrix::new();
    for (i, source) in [FULL, RECIPROCAL, SPARSE, SPARSE_RECIPROCAL]
        .iter()
        .enumerate()
    {
        let words: Vec<_> = source
            .iter()
            .flat_map(|&v| [(v as u64).to_string(), (v >> 64).to_string()])
            .collect();
        let original = rows(&words);
        let unchecked = unverified(&words);
        assert!(!unchecked.is_empty());
        for (j, head) in [
            "pub static COEFFICIENTS: [(u64, u64); 12]",
            "const SCALE: [(u64, u64); 12]",
            "const SIZE: usize = 12;\n\npub static FORMAT: [(u64, u64); SIZE]",
        ]
        .iter()
        .enumerate()
        {
            let code = format!("{head} = [\n  {original}\n];");
            let id = format!("scaled/{i}/{j}");
            for hint in HINTS {
                let gate = Gate::ALL[(i + j) % 5];
                m.check(&id, gate, hint, &code, &[]);
                m.check_from(
                    &id,
                    gate,
                    hint,
                    &format!("{code}\nlet id = 4242424242424242;\n// {KEY}"),
                    code.len(),
                    &[("KREDITKARTE", "4242424242424242"), ("API_KEY", KEY)],
                );
                for (n, changed) in [
                    code.replace("12]", "11]").replace("= 12;", "= 11;"),
                    code.replace("12]", "13]").replace("= 12;", "= 13;"),
                    code.replacen("(0, ", "(00, ", 1),
                    code.replace("(u64, u64)", "(u64, i64)"),
                    code.replace("];", "]"),
                    code.replace("),\n];", "),\n  (0, 0),\n];"),
                    code.replace("const SIZE: usize = 12;", "const OTHER_SIZE: usize = 12;"),
                    code.replace("= [\n", "= [\n  /* gap */\n"),
                ]
                .iter()
                .enumerate()
                {
                    if *changed != code {
                        m.check(
                            &format!("{id}/malformed/{n}"),
                            gate,
                            hint,
                            changed,
                            &unchecked,
                        );
                    }
                }
            }
            for k in 0..words.len() {
                let mut mutated = words.clone();
                mutated[k] = "4242424242424242".to_owned();
                let wanted = unverified(&mutated);
                assert!(wanted.contains(&("KREDITKARTE", "4242424242424242")));
                let changed = code.replace(&original, &rows(&mutated));
                m.check(
                    &format!("{id}/insert/{k}"),
                    Gate::ALL[k % 5],
                    HINTS[k % 4],
                    &changed,
                    &wanted,
                );
            }
        }
    }
    m.finish("Scaled formatting coefficients");
}

#[test]
fn static_geometric_sequences_also_require_exact_elements() {
    let mut m = Matrix::new();
    for (i, base) in [3u64, 5, 7].into_iter().enumerate() {
        let words: Vec<_> = (0..64)
            .map_while(|power| base.checked_pow(power))
            .map(|n| n.to_string())
            .collect();
        let len = words.len();
        let code = format!(
            "static COEFFICIENTS: [u64; {len}] = [{}];",
            words.join(", ")
        );
        for hint in HINTS {
            m.check("static", Gate::ALL[i], hint, &code, &[]);
            for k in 0..len {
                let mut mutated = words.clone();
                mutated[k] = "4242424242424242".to_string();
                let text = format!(
                    "static COEFFICIENTS: [u64; {len}] = [{}];",
                    mutated.join(", ")
                );
                m.check(
                    &format!("static/{i}/{k}"),
                    Gate::ALL[(i + k) % 5],
                    hint,
                    &text,
                    &unverified(&mutated),
                );
            }
        }
    }
    m.finish("Static arithmetic sequences");
}
