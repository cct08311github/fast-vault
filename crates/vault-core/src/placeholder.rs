//! KeePass substitution syntaxes (design section 8, list taken from KeePassXC 2.8.0).

const NAMES: [&str; 9] = [
    "TITLE", "USERNAME", "PASSWORD", "NOTES", "TOTP", "TIMEOTP", "URL", "UUID", "DB_DIR",
];
const URL_PARTS: [&str; 12] = [
    "RMVSCM",
    "WITHOUTSCHEME",
    "SCM",
    "SCHEME",
    "HOST",
    "PORT",
    "PATH",
    "QUERY",
    "FRAGMENT",
    "USERINFO",
    "USERNAME",
    "PASSWORD",
];
const DATE_PARTS: [&str; 7] = ["SIMPLE", "YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND"];
// These take free text, so the opening alone is enough to refuse.
const OPEN_ENDED: [&str; 4] = ["S:", "REF:", "T-CONV:", "T-REPLACE-RX:"];

/// Whether the text holds any of the syntaxes, ignoring ASCII case.
pub fn contains(text: &str) -> bool {
    text.split('{').skip(1).any(starts_syntax)
}

// `rest` is what follows one `{`, up to the next one.
fn starts_syntax(rest: &str) -> bool {
    if OPEN_ENDED.iter().any(|p| strip(rest, p).is_some()) {
        return true;
    }
    let Some((name, _)) = rest.split_once('}') else {
        return false;
    };
    let one_of = |name: &str, list: &[&str]| list.iter().any(|x| name.eq_ignore_ascii_case(x));
    if let Some(part) = strip(name, "URL:") {
        one_of(part, &URL_PARTS)
    } else if let Some(part) = strip(name, "DT_") {
        one_of(strip(part, "UTC_").unwrap_or(part), &DATE_PARTS)
    } else {
        one_of(name, &NAMES)
    }
}

fn strip<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text.get(prefix.len()..))?
}
