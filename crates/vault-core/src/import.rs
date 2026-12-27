//! CSV import (design 10). Everything is text: nothing is interpreted, and
//! nothing is dropped without being reported.

use std::collections::{HashMap, HashSet};

use encoding_rs::{BIG5, DecoderResult, GB18030, UTF_8, UTF_16BE, UTF_16LE};
use zeroize::Zeroizing;

use crate::placeholder;

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 20_000;
// No supported exporter comes near this; it bounds what one line can allocate.
const MAX_COLUMNS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    Big5,
    Gb18030,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    TooLarge,
    TooManyRows,
    TooManyColumns,
    /// `row` counts from 1 as a spreadsheet shows it, header included.
    Undecodable {
        row: usize,
    },
    UnterminatedQuote {
        row: usize,
    },
    /// No password column was recognised; map the columns by hand.
    UnknownHeader,
}

/// Column index of each field.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub title: Option<usize>,
    pub username: Option<usize>,
    pub password: Option<usize>,
    pub url: Option<usize>,
    pub notes: Option<usize>,
    pub group: Option<usize>,
    pub totp: Option<usize>,
}

impl Mapping {
    /// In the order in which the fields are declared.
    pub fn fields(&mut self) -> [&mut Option<usize>; 7] {
        [
            &mut self.title,
            &mut self.username,
            &mut self.password,
            &mut self.url,
            &mut self.notes,
            &mut self.group,
            &mut self.totp,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Columns {
    /// Map by the header row.
    Auto,
    Manual {
        mapping: Mapping,
        has_header: bool,
    },
}

pub struct Flags {
    pub missing_title: bool,
    pub missing_username: bool,
    pub missing_password: bool,
    /// Outside printable ASCII, which a wrongly guessed encoding can cause.
    pub unusual_password: bool,
    pub placeholder: bool,
    pub unstorable: bool,
    /// Title, user name and address like another row.
    pub duplicate_in_file: bool,
    /// An earlier row holds exactly the same.
    pub repeated: bool,
    pub duplicate_existing: bool,
}

pub struct Row {
    pub row: usize,
    pub title: Zeroizing<String>,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub url: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub group: Zeroizing<String>,
    pub totp: Option<Zeroizing<String>>,
    pub flags: Flags,
}

/// A column that holds data but maps to no field.
pub struct Unmapped {
    pub column: usize,
    pub header: Zeroizing<String>,
    /// How many rows have something in it.
    pub rows: usize,
}

pub struct Import {
    pub encoding: Encoding,
    /// The bytes could have been read in another encoding as well, so the
    /// user should look at the result.
    pub guessed: bool,
    /// What was used, also if it was found out from the header.
    pub mapping: Mapping,
    /// Of the longest row.
    pub columns: usize,
    pub header: Vec<Zeroizing<String>>,
    pub rows: Vec<Row>,
    pub unmapped: Vec<Unmapped>,
}

/// `existing` holds (title, username, url) of the entries already in the vault.
pub fn parse(
    bytes: &[u8],
    encoding: Option<Encoding>,
    columns: &Columns,
    existing: &[(&str, &str, &str)],
) -> Result<Import, ImportError> {
    if bytes.len() > MAX_BYTES {
        return Err(ImportError::TooLarge);
    }
    let (guessed, (encoding, text)) = match encoding {
        Some(e) => (false, (e, decode(bytes, e))),
        None => detect(bytes),
    };
    let text = text.map_err(|failed| ImportError::Undecodable { row: failed.row() })?;

    // The reader would drop one more U+FEFF by itself and see other quotes than `scan`.
    let text = text.trim_start_matches('\u{feff}');

    let has_header = !matches!(
        columns,
        Columns::Manual {
            has_header: false,
            ..
        }
    );
    let lines = scan(text, MAX_ROWS + usize::from(has_header), MAX_COLUMNS)?;
    if let (true, Some(&row)) = (lines.open_quote, lines.rows.last()) {
        return Err(ImportError::UnterminatedQuote { row });
    }

    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    // Never `zip`: a record must not be lost if the row numbers ever fall short.
    let mut records = reader.records().enumerate().map(|(i, record)| {
        let row = lines.rows.get(i).copied().unwrap_or(i + 1);
        (record, row)
    });

    let mut header = Vec::new();
    if has_header && let Some((record, row)) = records.next() {
        let record = record.map_err(|_| ImportError::Undecodable { row })?;
        header = record.iter().map(owned).collect();
    }
    let mut mapping = match columns {
        Columns::Manual { mapping, .. } => mapping.clone(),
        Columns::Auto => auto_mapping(&header),
    };
    if matches!(columns, Columns::Auto) && mapping.password.is_none() {
        return Err(ImportError::UnknownHeader);
    }
    let mapped: HashSet<usize> = mapping.fields().into_iter().filter_map(|c| *c).collect();

    let mut rows = Vec::new();
    let mut longest = header.len();
    let mut unmapped_rows = [0usize; MAX_COLUMNS];
    for (record, row) in records {
        let record = record.map_err(|_| ImportError::Undecodable { row })?;
        longest = longest.max(record.len());
        for (column, (count, cell)) in unmapped_rows.iter_mut().zip(&record).enumerate() {
            if !cell.is_empty() && !mapped.contains(&column) {
                *count += 1;
            }
        }
        let cell = |column: Option<usize>| owned(column.and_then(|i| record.get(i)).unwrap_or(""));
        let totp = cell(mapping.totp);
        let mut entry = Row {
            row,
            title: cell(mapping.title),
            username: cell(mapping.username),
            password: cell(mapping.password),
            url: cell(mapping.url),
            notes: cell(mapping.notes),
            group: cell(mapping.group),
            totp: (!totp.is_empty()).then_some(totp),
            flags: Flags {
                missing_title: false,
                missing_username: false,
                missing_password: false,
                unusual_password: false,
                placeholder: false,
                unstorable: false,
                duplicate_in_file: false,
                repeated: false,
                duplicate_existing: false,
            },
        };
        flag_content(&mut entry);
        rows.push(entry);
    }
    flag_duplicates(&mut rows, existing);

    let unmapped = unmapped_rows
        .into_iter()
        .enumerate()
        .filter(|&(_, count)| count > 0)
        .map(|(column, count)| Unmapped {
            column,
            header: owned(header.get(column).map_or("", |h| h.as_str())),
            rows: count,
        })
        .collect();
    Ok(Import {
        encoding,
        guessed,
        mapping,
        columns: longest,
        header,
        rows,
        unmapped,
    })
}

fn owned(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

struct Undecoded {
    /// What was read before the bad bytes.
    prefix: Zeroizing<String>,
    read: usize,
}

impl Undecoded {
    fn row(mut self) -> usize {
        // The extra character stands for the bad one, so its row is the last.
        self.prefix.push('x');
        let text = self.prefix.trim_start_matches('\u{feff}');
        scan(text, usize::MAX, usize::MAX)
            .ok()
            .and_then(|lines| lines.rows.last().copied())
            .unwrap_or(1)
    }
}

/// Strict decoding: no replacement characters.
fn decode(bytes: &[u8], encoding: Encoding) -> Result<Zeroizing<String>, Undecoded> {
    let (codec, bom): (_, &[u8]) = match encoding {
        Encoding::Utf8 => (UTF_8, b"\xef\xbb\xbf"),
        Encoding::Utf16Le => (UTF_16LE, b"\xff\xfe"),
        Encoding::Utf16Be => (UTF_16BE, b"\xfe\xff"),
        Encoding::Big5 => (BIG5, b""),
        Encoding::Gb18030 => (GB18030, b""),
    };
    let bytes = bytes.strip_prefix(bom).unwrap_or(bytes);
    let mut decoder = codec.new_decoder_without_bom_handling();
    // Sized once so that no partial copy is left behind by growing. The input
    // is at most MAX_BYTES, so the size cannot overflow.
    let size = decoder
        .max_utf8_buffer_length_without_replacement(bytes.len())
        .unwrap_or(MAX_BYTES * 3);
    let mut text = Zeroizing::new(String::with_capacity(size));
    let (result, read) = decoder.decode_to_string_without_replacement(bytes, &mut text, true);
    match result {
        DecoderResult::InputEmpty => Ok(text),
        _ => Err(Undecoded { prefix: text, read }),
    }
}

type Decoded = (Encoding, Result<Zeroizing<String>, Undecoded>);

/// With whether it is only a guess.
fn detect(bytes: &[u8]) -> (bool, Decoded) {
    let with = |e| (e, decode(bytes, e));
    let sure = |e| (false, with(e));
    match bytes {
        [0xef, 0xbb, 0xbf, ..] => return sure(Encoding::Utf8),
        [0xff, 0xfe, ..] => return sure(Encoding::Utf16Le),
        [0xfe, 0xff, ..] => return sure(Encoding::Utf16Be),
        // A CSV mostly starts with ASCII, so a zero byte gives UTF-16 away. Some
        // Chinese characters have one too, on the other side.
        [a, 0, ..] if *a != 0 => return (true, with(Encoding::Utf16Le)),
        [0, b, ..] if *b != 0 => return (true, with(Encoding::Utf16Be)),
        _ => {}
    }
    let both = || (with(Encoding::Big5), with(Encoding::Gb18030));
    if let Ok(text) = std::str::from_utf8(bytes) {
        // Some common words of GB2312 are also valid UTF-8, of two bytes for
        // each letter. A longer one hardly ever comes about by chance.
        let short = !text.is_ascii() && text.chars().all(|c| c.len_utf8() < 3);
        let (big5, gb) = if short {
            both()
        } else {
            return sure(Encoding::Utf8);
        };
        let either = big5.1.is_ok() || gb.1.is_ok();
        return (either, with(Encoding::Utf8));
    }
    match both() {
        // Both can often read the same bytes.
        (big5 @ (_, Ok(_)), gb @ (_, Ok(_))) => {
            (true, if looks_like_big5(bytes) { big5 } else { gb })
        }
        (good @ (_, Ok(_)), _) | (_, good @ (_, Ok(_))) => (false, good),
        // Report the row from whichever got further.
        ((a, Err(big5)), (b, Err(gb))) => {
            if big5.read > gb.read {
                (false, (a, Err(big5)))
            } else {
                (false, (b, Err(gb)))
            }
        }
    }
}

// Counts the characters that are common in one and rare in the other. In Big5
// many have a second byte below 0x80, and the most common begin with 0xA4 to
// 0xAF, where GB2312 has foreign letters and nothing. Half of the common ones
// of GB2312 begin above 0xC6, where Big5 has the rare ones, and its
// wide punctuation with 0xA3, where Big5 has phonetic signs. Taiwan writes Big5,
// so that is the answer when nothing speaks for either.
fn looks_like_big5(bytes: &[u8]) -> bool {
    let (mut big5, mut gb) = (0usize, 0usize);
    let mut rest = bytes.iter();
    while let Some(&lead) = rest.next() {
        if lead < 0x81 {
            continue;
        }
        match (lead, rest.next()) {
            (_, Some(..0x80)) | (0xa4..=0xaf, _) => big5 += 1,
            (0xa3 | 0xc7.., _) => gb += 1,
            _ => {}
        }
    }
    big5 >= gb
}

struct Lines {
    /// Spreadsheet row number of each non-blank record.
    rows: Vec<usize>,
    open_quote: bool,
}

// Finds row numbers and unterminated quotes, neither of which the CSV reader
// reports, and applies the limits before anything large is built.
fn scan(text: &str, max_records: usize, max_columns: usize) -> Result<Lines, ImportError> {
    let mut rows = Vec::new();
    let (mut row, mut columns) = (1, 1);
    let (mut quoted, mut field_start, mut content) = (false, true, false);
    let mut bytes = text.bytes().peekable();
    loop {
        let byte = bytes.next();
        if quoted && byte.is_some() {
            if byte == Some(b'"') && bytes.next_if_eq(&b'"').is_none() {
                quoted = false;
            }
            continue;
        }
        match byte {
            None | Some(b'\r' | b'\n') => {
                if content {
                    if rows.len() >= max_records {
                        return Err(ImportError::TooManyRows);
                    }
                    rows.push(row);
                }
                if byte.is_none() {
                    break;
                }
                if byte == Some(b'\r') {
                    bytes.next_if_eq(&b'\n');
                }
                row += 1;
                columns = 1;
                (field_start, content) = (true, false);
            }
            Some(b',') => {
                columns += 1;
                if columns > max_columns {
                    return Err(ImportError::TooManyColumns);
                }
                (field_start, content) = (true, true);
            }
            Some(b) => {
                quoted = field_start && b == b'"';
                (field_start, content) = (false, true);
            }
        }
    }
    Ok(Lines {
        rows,
        open_quote: quoted,
    })
}

fn auto_mapping(header: &[Zeroizing<String>]) -> Mapping {
    let find = |names: &[&str]| {
        header
            .iter()
            .position(|h| names.iter().any(|n| h.trim().eq_ignore_ascii_case(n)))
    };
    Mapping {
        title: find(&["title", "name"]),
        username: find(&["username", "login_username"]),
        password: find(&["password", "login_password"]),
        url: find(&["url", "login_uri", "website"]),
        notes: find(&["notes", "note"]),
        group: find(&["group", "folder", "collections"]),
        totp: find(&["totp", "login_totp", "otpauth", "one-time password"]),
    }
}

fn flag_content(row: &mut Row) {
    let texts = [
        &row.title,
        &row.username,
        &row.password,
        &row.url,
        &row.notes,
        &row.group,
    ]
    .into_iter()
    .chain(&row.totp);
    let (mut placeholder, mut unstorable) = (false, false);
    for text in texts {
        placeholder |= placeholder::contains(text);
        unstorable |= text.chars().any(|c| !xml_char(c));
    }
    row.flags.placeholder = placeholder;
    row.flags.unstorable = unstorable;
    row.flags.missing_title = row.title.is_empty();
    row.flags.missing_username = row.username.is_empty();
    row.flags.missing_password = row.password.is_empty();
    row.flags.unusual_password = !row.password.bytes().all(|b| matches!(b, b' '..=b'~'));
}

// The Char production of XML 1.0; surrogates cannot occur in a `char`.
fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{10000}'..)
}

fn flag_duplicates(rows: &mut [Row], existing: &[(&str, &str, &str)]) {
    let existing: HashSet<_> = existing.iter().copied().collect();
    let mut count: HashMap<(&str, &str, &str), usize> = HashMap::new();
    for row in rows.iter() {
        *count.entry(identity(row)).or_default() += 1;
    }
    let mut seen = HashSet::new();
    let found: Vec<_> = rows
        .iter()
        .map(|row| {
            let key = identity(row);
            (
                count.get(&key).is_some_and(|&n| n > 1),
                existing.contains(&key),
                !seen.insert(content(row)),
            )
        })
        .collect();
    for (row, (in_file, known, repeated)) in rows.iter_mut().zip(found) {
        row.flags.duplicate_in_file = in_file;
        row.flags.duplicate_existing = known;
        row.flags.repeated = repeated;
    }
}

fn content(row: &Row) -> [&str; 7] {
    let totp = row.totp.as_ref().map_or("", |t| t.as_str());
    let (title, user, url) = identity(row);
    [
        title,
        user,
        url,
        &row.password,
        &row.notes,
        &row.group,
        totp,
    ]
}

fn identity(row: &Row) -> (&str, &str, &str) {
    (&row.title, &row.username, &row.url)
}
