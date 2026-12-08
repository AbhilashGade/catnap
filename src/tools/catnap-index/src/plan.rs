use anyhow::{Context, Result, bail};
use regex_automata::meta::Regex;
use regex_syntax::ParserBuilder;
use regex_syntax::hir::{
    Capture, Class, ClassBytes, ClassBytesRange, ClassUnicode, ClassUnicodeRange, Hir, HirKind,
};

const DEFAULT_LIMIT: usize = 50;
const MAX_CLASS_MEMBERS: usize = 4;
const MAX_EXACT_REPEAT: u32 = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Plan {
    All,
    Grams(Vec<u32>),
    And(Vec<Plan>),
    Or(Vec<Plan>),
}

pub struct Query {
    pub regex: regex_automata::meta::Regex,
    pub plan: Plan,
    pub path: Option<regex_automata::meta::Regex>,
    pub limit: usize,
}

impl Query {
    pub fn new(
        pattern: &str,
        fixed: bool,
        path_filter: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Self> {
        // Determine case from the user's pattern, not from the escaped form used for -F.
        let case_insensitive = !has_uppercase(pattern);
        let escaped = fixed.then(|| regex_syntax::escape(pattern));
        let source = escaped.as_deref().unwrap_or(pattern);

        let hir = parse(source, case_insensitive).context("invalid search pattern")?;
        let hir = one_line(&hir)?;
        let regex = Regex::builder()
            .build_from_hir(&hir)
            .context("failed to build search regex")?;
        let plan = simplify(from_hir(&hir));

        let path = path_filter
            .map(|pattern| {
                let hir = parse(pattern, !has_uppercase(pattern)).context("invalid path filter")?;
                let hir = one_line(&hir).context("invalid path filter")?;
                Regex::builder()
                    .build_from_hir(&hir)
                    .context("failed to build path filter regex")
            })
            .transpose()?;

        Ok(Self {
            regex,
            plan,
            path,
            limit: if limit == 0 { DEFAULT_LIMIT } else { limit },
        })
    }
}

fn parse(pattern: &str, case_insensitive: bool) -> Result<Hir> {
    let mut builder = ParserBuilder::new();
    builder.case_insensitive(case_insensitive).multi_line(true);
    builder
        .build()
        .parse(pattern)
        .with_context(|| format!("could not parse {pattern:?}"))
}

/// Smart case considers uppercase letters in the pattern itself, but not letters
/// which are part of an escape. In particular, the D in \D and W in \W do not
/// make an otherwise lowercase pattern case-sensitive.
fn has_uppercase(pattern: &str) -> bool {
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            if ch.is_uppercase() {
                return true;
            }
            continue;
        }

        let Some(escape) = chars.next() else {
            break;
        };
        match escape {
            'x' | 'u' | 'U' => {
                if chars.peek() == Some(&'{') {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ch == '}' {
                            break;
                        }
                    }
                } else {
                    let digits = match escape {
                        'x' => 2,
                        'u' => 4,
                        'U' => 8,
                        _ => unreachable!(),
                    };
                    for _ in 0..digits {
                        chars.next();
                    }
                }
            }
            'p' | 'P' => {
                if chars.peek() == Some(&'{') {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ch == '}' {
                            break;
                        }
                    }
                } else {
                    // The one-letter form, for example \pL.
                    chars.next();
                }
            }
            _ => {}
        }
    }
    false
}

/// Rebuild an HIR so no match can contain a newline. Literal newlines cannot be
/// removed without changing which surrounding literals are adjacent, so reject
/// those instead. Classes have already been negated and case-folded by the HIR
/// translator; subtracting LF here therefore also handles negated classes, \s,
/// and dotall, in both their Unicode and byte-oriented forms.
fn one_line(hir: &Hir) -> Result<Hir> {
    Ok(match hir.kind() {
        HirKind::Empty => Hir::empty(),
        HirKind::Literal(literal) => {
            if memchr::memchr(b'\n', &literal.0).is_some() {
                bail!("a search pattern cannot contain a literal newline");
            }
            Hir::literal(literal.0.clone())
        }
        HirKind::Class(Class::Unicode(class)) => {
            let mut class = class.clone();
            class.difference(&ClassUnicode::new([ClassUnicodeRange::new('\n', '\n')]));
            Hir::class(Class::Unicode(class))
        }
        HirKind::Class(Class::Bytes(class)) => {
            let mut class = class.clone();
            class.difference(&ClassBytes::new([ClassBytesRange::new(b'\n', b'\n')]));
            Hir::class(Class::Bytes(class))
        }
        HirKind::Look(look) => Hir::look(*look),
        HirKind::Repetition(repetition) => {
            Hir::repetition(repetition.with(one_line(&repetition.sub)?))
        }
        HirKind::Capture(capture) => Hir::capture(Capture {
            index: capture.index,
            name: capture.name.clone(),
            sub: Box::new(one_line(&capture.sub)?),
        }),
        HirKind::Concat(subs) => {
            Hir::concat(subs.iter().map(one_line).collect::<Result<Vec<_>>>()?)
        }
        HirKind::Alternation(subs) => {
            Hir::alternation(subs.iter().map(one_line).collect::<Result<Vec<_>>>()?)
        }
    })
}

fn from_hir(hir: &Hir) -> Plan {
    match hir.kind() {
        HirKind::Literal(literal) => grams(&literal.0),
        HirKind::Concat(subs) => {
            let mut plans = Vec::new();
            let mut run = Vec::new();
            for sub in subs {
                if let Some(bytes) = fixed_bytes(sub) {
                    run.extend(bytes);
                } else {
                    flush_run(&mut run, &mut plans);
                    plans.push(from_hir(sub));
                }
            }
            flush_run(&mut run, &mut plans);
            Plan::And(plans)
        }
        HirKind::Alternation(subs) => Plan::Or(subs.iter().map(from_hir).collect()),
        HirKind::Repetition(repetition) if repetition.min >= 1 => from_hir(&repetition.sub),
        HirKind::Capture(capture) => from_hir(&capture.sub),
        HirKind::Empty | HirKind::Class(_) | HirKind::Look(_) | HirKind::Repetition(_) => Plan::All,
    }
}

fn flush_run(run: &mut Vec<u8>, plans: &mut Vec<Plan>) {
    if !run.is_empty() {
        plans.push(grams(run));
        run.clear();
    }
}

/// Return the byte string matched by a node when every match is that string up
/// to ASCII case. Such strings are normalized by the index's ASCII-lowercasing
/// and its Kelvin-sign/long-s substitutions.
fn fixed_bytes(hir: &Hir) -> Option<Vec<u8>> {
    match hir.kind() {
        HirKind::Literal(literal) => Some(literal.0.to_vec()),
        HirKind::Class(class) => class_byte(class).map(|byte| vec![byte]),
        HirKind::Concat(subs) => {
            let mut bytes = Vec::new();
            for sub in subs {
                bytes.extend(fixed_bytes(sub)?);
            }
            Some(bytes)
        }
        HirKind::Repetition(repetition)
            if repetition.max == Some(repetition.min) && repetition.min <= MAX_EXACT_REPEAT =>
        {
            if repetition.min == 0 {
                return Some(Vec::new());
            }
            let sub = fixed_bytes(&repetition.sub)?;
            let len = sub.len().checked_mul(repetition.min as usize)?;
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(len).ok()?;
            for _ in 0..repetition.min {
                bytes.extend_from_slice(&sub);
            }
            Some(bytes)
        }
        _ => None,
    }
}

/// Recognize a class which always contributes the same normalized ASCII byte.
/// Small classes are sufficient for the HIR produced by case-insensitive ASCII
/// literals, including Unicode's two non-ASCII-to-ASCII simple folds.
fn class_byte(class: &Class) -> Option<u8> {
    fn accept(folded: &mut Option<u8>, byte: u8) -> Option<()> {
        match *folded {
            None => *folded = Some(byte),
            Some(previous) if previous == byte => {}
            Some(_) => return None,
        }
        Some(())
    }

    let mut folded = None;
    let mut members = 0usize;
    match class {
        Class::Unicode(class) => {
            for range in class.ranges() {
                members += range.len();
                if members > MAX_CLASS_MEMBERS {
                    return None;
                }
                for value in u32::from(range.start())..=u32::from(range.end()) {
                    let ch = char::from_u32(value)?;
                    let byte = match ch {
                        '\u{212A}' => b'k',
                        '\u{017F}' => b's',
                        ch if ch.is_ascii() => (ch as u8).to_ascii_lowercase(),
                        _ => return None,
                    };
                    accept(&mut folded, byte)?;
                }
            }
        }
        Class::Bytes(class) => {
            for range in class.ranges() {
                members += range.len();
                if members > MAX_CLASS_MEMBERS {
                    return None;
                }
                for byte in range.start()..=range.end() {
                    if !byte.is_ascii() {
                        return None;
                    }
                    accept(&mut folded, byte.to_ascii_lowercase())?;
                }
            }
        }
    }
    folded
}

fn grams(bytes: &[u8]) -> Plan {
    let mut grams: Vec<u32> = crate::trigram::literal_trigrams(bytes)
        .into_iter()
        .collect();
    if grams.is_empty() {
        return Plan::All;
    }
    grams.sort_unstable();
    grams.dedup();
    Plan::Grams(grams)
}

fn simplify(plan: Plan) -> Plan {
    fn collect_and(plan: Plan, grams: &mut Vec<u32>, rest: &mut Vec<Plan>) {
        match plan {
            Plan::All => {}
            Plan::Grams(gs) => grams.extend(gs),
            Plan::And(children) => {
                for child in children {
                    collect_and(child, grams, rest);
                }
            }
            other => rest.push(other),
        }
    }

    fn collect_or(plan: Plan, out: &mut Vec<Plan>) -> bool {
        match plan {
            Plan::All => true,
            Plan::Or(children) => {
                for child in children {
                    if collect_or(child, out) {
                        return true;
                    }
                }
                false
            }
            other => {
                out.push(other);
                false
            }
        }
    }

    match plan {
        Plan::All => Plan::All,
        Plan::Grams(mut grams) => {
            grams.sort_unstable();
            grams.dedup();
            if grams.is_empty() {
                Plan::All
            } else {
                Plan::Grams(grams)
            }
        }
        Plan::And(children) => {
            let mut grams = Vec::new();
            let mut rest = Vec::new();
            for child in children {
                collect_and(simplify(child), &mut grams, &mut rest);
            }
            grams.sort_unstable();
            grams.dedup();
            if !grams.is_empty() {
                rest.insert(0, Plan::Grams(grams));
            }
            match rest.len() {
                0 => Plan::All,
                1 => rest.pop().unwrap(),
                _ => Plan::And(rest),
            }
        }
        Plan::Or(children) => {
            let mut out = Vec::new();
            for child in children {
                if collect_or(simplify(child), &mut out) {
                    return Plan::All;
                }
            }
            match out.len() {
                0 => Plan::All,
                1 => out.pop().unwrap(),
                _ => Plan::Or(out),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(pattern: &str) -> Query {
        Query::new(pattern, false, None, 50).unwrap()
    }

    fn gram(bytes: &[u8]) -> u32 {
        assert_eq!(bytes.len(), 3);
        bytes.iter().fold(0, |key, byte| {
            (key << 8) | u32::from(byte.to_ascii_lowercase())
        })
    }

    fn expected_grams(text: &str) -> Plan {
        let mut grams: Vec<_> = text.as_bytes().windows(3).map(gram).collect();
        grams.sort_unstable();
        grams.dedup();
        if grams.is_empty() {
            Plan::All
        } else {
            Plan::Grams(grams)
        }
    }

    fn assert_plan(pattern: &str, expected: Plan) {
        assert_eq!(compile(pattern).plan, expected, "pattern: {pattern}");
    }

    #[test]
    fn design_table_invoice() {
        assert_plan("invoice", expected_grams("invoice"));
    }

    #[test]
    fn design_table_sensitive_prefix() {
        assert_plan(r"INV-2024-\d+", expected_grams("inv-2024-"));
    }

    #[test]
    fn design_table_alternation_and_suffix() {
        assert_plan(
            r"(acme|globex) corp",
            Plan::And(vec![
                expected_grams(" corp"),
                Plan::Or(vec![expected_grams("acme"), expected_grams("globex")]),
            ]),
        );
    }

    #[test]
    fn design_table_short_runs_fall_back_to_all() {
        assert_plan("ab.*cd", Plan::All);
    }

    #[test]
    fn design_table_required_repetition() {
        assert_plan("a+bcd", expected_grams("bcd"));
    }

    #[test]
    fn design_table_optional_group() {
        assert_plan("(foo)?barbaz", expected_grams("barbaz"));
    }

    #[test]
    fn design_table_exact_repetition_joins_run() {
        assert_plan("x{3}yz", expected_grams("xxxyz"));
    }

    #[test]
    fn design_table_kelvin_and_long_s() {
        assert_plan("kiosks", expected_grams("kiosks"));
        let query = compile("kiosks");
        assert!(query.regex.is_match("KIOSKS"));
        assert!(query.regex.is_match("\u{212A}ios\u{212A}\u{017F}"));
    }

    #[test]
    fn design_table_non_ascii_class_breaks_run() {
        assert_plan("müller", expected_grams("ller"));
    }

    #[test]
    fn adjacent_fixed_classes_share_cross_boundary_grams() {
        assert_plan("in[Vv]oice", expected_grams("invoice"));
        assert_plan("abc[Kk\\u{212A}]def", expected_grams("abckdef"));
    }

    #[test]
    fn exact_repeat_limit_is_conservative() {
        let repeated = "x".repeat(16) + "yz";
        assert_plan("x{16}yz", expected_grams(&repeated));
        assert_plan("x{17}yz", Plan::All);
        assert_plan("(?:ab){3}cd", expected_grams("abababcd"));
    }

    #[test]
    fn short_literals_and_empty_patterns_are_all() {
        assert_plan("ab", Plan::All);
        assert_plan("", Plan::All);
        assert_plan("(?:ab)*cd", Plan::All);
    }

    #[test]
    fn duplicate_grams_are_sorted_and_removed() {
        assert_plan("aaaaa", expected_grams("aaa"));
        let Plan::Grams(grams) = compile("aaaaab").plan else {
            panic!("expected grams");
        };
        assert!(grams.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn simplify_flattens_and_merges_all_and_grams() {
        let a = gram(b"aaa");
        let b = gram(b"bbb");
        let c = gram(b"ccc");
        let branch = Plan::Or(vec![Plan::Grams(vec![c]), Plan::All]);
        assert_eq!(simplify(branch), Plan::All);

        let branch = Plan::Or(vec![Plan::Grams(vec![c]), Plan::Grams(vec![b])]);
        let plan = Plan::And(vec![
            Plan::Grams(vec![b, a, b]),
            Plan::And(vec![
                Plan::All,
                Plan::Grams(vec![c, a]),
                Plan::Or(vec![branch.clone()]),
            ]),
            Plan::All,
        ]);
        assert_eq!(
            simplify(plan),
            Plan::And(vec![Plan::Grams(vec![a, b, c]), branch])
        );
    }

    #[test]
    fn simplify_collapses_singleton_and_empty_composites() {
        assert_eq!(simplify(Plan::And(vec![])), Plan::All);
        assert_eq!(simplify(Plan::Or(vec![])), Plan::All);
        assert_eq!(
            simplify(Plan::And(vec![Plan::Or(vec![Plan::Grams(vec![7])])])),
            Plan::Grams(vec![7])
        );
        assert_eq!(simplify(Plan::Grams(vec![])), Plan::All);
    }

    #[test]
    fn fixed_patterns_are_escaped_before_parsing() {
        let query = Query::new("a.b", true, None, 50).unwrap();
        assert!(query.regex.is_match("a.b"));
        assert!(query.regex.is_match("A.B"));
        assert!(!query.regex.is_match("axb"));
        assert_eq!(query.plan, expected_grams("a.b"));

        let query = Query::new("A.B", true, None, 50).unwrap();
        assert!(query.regex.is_match("A.B"));
        assert!(!query.regex.is_match("a.b"));
    }

    #[test]
    fn invalid_patterns_are_errors() {
        assert!(Query::new("(", false, None, 50).is_err());
        assert!(Query::new("ok", false, Some("("), 50).is_err());
    }

    #[test]
    fn whitespace_cannot_match_across_a_line() {
        let query = compile(r"foo\s+bar");
        assert!(query.regex.is_match("foo\t  bar"));
        assert!(!query.regex.is_match("foo\nbar"));
        assert!(!query.regex.is_match("foo \n bar"));
    }

    #[test]
    fn dotall_cannot_match_a_newline() {
        let query = compile("(?s)a.b");
        assert!(query.regex.is_match("a\rb"));
        assert!(query.regex.is_match("axb"));
        assert!(!query.regex.is_match("a\nb"));

        let query = compile(r"(?-u:a[\x00-\x7F]b)");
        assert!(query.regex.is_match("axb"));
        assert!(!query.regex.is_match("a\nb"));

        let byte_dotall = Hir::class(Class::Bytes(ClassBytes::new([ClassBytesRange::new(
            0,
            u8::MAX,
        )])));
        let rewritten = one_line(&byte_dotall).unwrap();
        let HirKind::Class(Class::Bytes(class)) = rewritten.kind() else {
            panic!("expected a byte class");
        };
        assert!(
            class
                .ranges()
                .iter()
                .all(|range| { range.start() > b'\n' || range.end() < b'\n' })
        );
    }

    #[test]
    fn negated_classes_cannot_match_a_newline() {
        let query = compile("a[^z]b");
        assert!(query.regex.is_match("a-b"));
        assert!(!query.regex.is_match("azb"));
        assert!(!query.regex.is_match("a\nb"));

        let query = compile(r"a[\nx]b");
        assert!(query.regex.is_match("axb"));
        assert!(!query.regex.is_match("a\nb"));
        assert!(!query.regex.is_match("a-b"));
    }

    #[test]
    fn literal_newlines_are_rejected() {
        assert!(Query::new("\n", false, None, 50).is_err());
        assert!(Query::new(r"\n", false, None, 50).is_err());
        assert!(Query::new("foo\nbar", false, None, 50).is_err());
        assert!(Query::new("foo\nbar", true, None, 50).is_err());
        assert!(Query::new(r"(?:foo\n)+", false, None, 50).is_err());
    }

    #[test]
    fn multiline_anchors_match_a_middle_line() {
        let query = compile("^paid$");
        assert!(query.regex.is_match("open\npaid\nclosed"));
        assert!(!query.regex.is_match("open\nnot paid\nclosed"));
    }

    #[test]
    fn smart_case_is_insensitive_for_lowercase_patterns() {
        let query = compile("invoice");
        assert!(query.regex.is_match("invoice"));
        assert!(query.regex.is_match("INVOICE"));
    }

    #[test]
    fn smart_case_is_sensitive_for_uppercase_patterns() {
        let query = compile("Invoice");
        assert!(query.regex.is_match("Invoice"));
        assert!(!query.regex.is_match("invoice"));
        assert!(!query.regex.is_match("INVOICE"));

        let query = compile("mÜller");
        assert!(query.regex.is_match("mÜller"));
        assert!(!query.regex.is_match("müller"));
    }

    #[test]
    fn uppercase_escape_names_do_not_enable_sensitive_case() {
        let query = compile(r"invoice\D");
        assert!(query.regex.is_match("INVOICE-"));
        let query = compile(r"invoice\W");
        assert!(query.regex.is_match("INVOICE!"));
    }

    #[test]
    fn uppercase_inside_other_escapes_does_not_count() {
        assert!(!has_uppercase(r"\D\W\x4A\x{4A}\u004A\U0000004A"));
        assert!(!has_uppercase(r"\p{Lu}\PL\pL"));
        assert!(has_uppercase(r"\x41B"));
        assert!(has_uppercase(r"\p{Lu}B"));
        assert!(has_uppercase(r"\\D"));
        assert!(!has_uppercase("müller"));
        assert!(has_uppercase("mÜller"));

        let query = compile(r"\x41bc");
        assert!(query.regex.is_match("aBC"));
    }

    #[test]
    fn path_filter_is_smart_case_and_multiline() {
        let query = Query::new("needle", false, Some("invoice"), 50).unwrap();
        assert!(query.path.as_ref().unwrap().is_match("INVOICE.TXT"));

        let query = Query::new("needle", false, Some("Invoice"), 50).unwrap();
        assert!(query.path.as_ref().unwrap().is_match("Invoice.txt"));
        assert!(!query.path.as_ref().unwrap().is_match("invoice.txt"));

        let query = Query::new("needle", false, Some("^paid$"), 50).unwrap();
        assert!(query.path.as_ref().unwrap().is_match("foo\npaid\nbar"));
    }

    #[test]
    fn zero_limit_uses_the_default() {
        assert_eq!(Query::new("x", false, None, 0).unwrap().limit, 50);
        assert_eq!(Query::new("x", false, None, 7).unwrap().limit, 7);
    }
}
