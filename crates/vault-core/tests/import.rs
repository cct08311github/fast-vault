use vault_core::import::{Columns, Encoding, Import, ImportError, Mapping, Row, parse};

fn read(bytes: &[u8]) -> Import {
    parse(bytes, None, &Columns::Auto, &[]).unwrap_or_else(|e| panic!("{e:?}"))
}

fn error(bytes: &[u8], encoding: Option<Encoding>) -> Option<ImportError> {
    parse(bytes, encoding, &Columns::Auto, &[]).err()
}

fn fields(row: &Row) -> [&str; 7] {
    [
        &row.title,
        &row.username,
        &row.password,
        &row.url,
        &row.notes,
        &row.group,
        row.totp.as_deref().map_or("", String::as_str),
    ]
}

fn unmapped(import: &Import) -> Vec<(&str, usize)> {
    import
        .unmapped
        .iter()
        .map(|u| (u.header.as_str(), u.rows))
        .collect()
}

const URL: &str = "https://host.example.test/";

// Header: password_csv_writer.cc of Chromium 159, and as Edge 155.0.4283.62 wrote it.
#[test]
fn chrome_and_edge() {
    let file = format!(
        "name,url,username,password,note\r\n\
         site,{URL},user01,test-Password-01,memo\r\n\
         two,{URL},user01,\"test-\"\"Password\"\",01\",\"line 1\r\nline 2\"\r\n\
         ,android://hash@com.example.test/,user01,test-Password-01,\r\n"
    );
    let import = read(file.as_bytes());
    assert_eq!(import.rows.len(), 3);
    assert_eq!(
        fields(&import.rows[0]),
        ["site", "user01", "test-Password-01", URL, "memo", "", ""]
    );
    assert_eq!(import.rows[0].row, 2);
    assert_eq!(
        fields(&import.rows[1]),
        [
            "two",
            "user01",
            "test-\"Password\",01",
            URL,
            "line 1\r\nline 2",
            "",
            ""
        ]
    );
    assert_eq!(
        fields(&import.rows[2]),
        [
            "",
            "user01",
            "test-Password-01",
            "android://hash@com.example.test/",
            "",
            "",
            ""
        ]
    );
    assert!(import.unmapped.is_empty());
}

// Header: LoginExport.sys.mjs of Firefox 162. A null is an empty cell without quotes,
// and the file does not end with a line break.
#[test]
fn firefox() {
    let file = format!(
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\r\n\
         \"{URL}\",\"user01\",\"test-Password-01\",,\"{URL}\",\"{{0123}}\",\"1\",\"2\",\"3\"\r\n\
         \"{URL}\",\"user01\",\"test-Password-01\",\"realm\",,\"{{4567}}\",\"1\",\"2\",\"3\""
    );
    let import = read(file.as_bytes());
    assert_eq!(import.rows.len(), 2);
    for row in &import.rows {
        assert_eq!(
            fields(row),
            ["", "user01", "test-Password-01", URL, "", "", ""]
        );
        assert!(row.flags.missing_title);
    }
    assert_eq!(
        unmapped(&import),
        [
            ("httpRealm", 1),
            ("formActionOrigin", 1),
            ("guid", 2),
            ("timeCreated", 2),
            ("timeLastUsed", 2),
            ("timePasswordChanged", 2)
        ]
    );
}

// Columns and their order: base-vault-export.service.ts of @bitwarden/cli 2026.11.2.
// Lines end with CRLF, the last one with nothing.
#[test]
fn bitwarden() {
    let urls = "https://a.example.test/,https://b.example.test/";
    let file = format!(
        "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\r\n\
         work,,login,site,memo,,0,,{URL},user01,test-Password-01,ABCDEF\r\n\
         ,,note,secret note,memo,,0,,,,,\r\n\
         ,,login,two,,pin: 1234,0,,\"{urls}\",user01,test-Password-01,"
    );
    let import = read(file.as_bytes());
    assert_eq!(import.rows.len(), 3);
    assert_eq!(
        fields(&import.rows[0]),
        [
            "site",
            "user01",
            "test-Password-01",
            URL,
            "memo",
            "work",
            "ABCDEF"
        ]
    );
    assert_eq!(
        fields(&import.rows[1]),
        ["secret note", "", "", "", "memo", "", ""]
    );
    assert!(import.rows[1].flags.missing_password);
    assert_eq!(
        fields(&import.rows[2]),
        ["two", "user01", "test-Password-01", urls, "", "", ""]
    );
    assert_eq!(
        unmapped(&import),
        [("type", 3), ("fields", 1), ("reprompt", 3)]
    );

    // Of an organization: collections in place of folder and favorite.
    let file = format!(
        "collections,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\r\n\
         \"a,b\",login,site,memo,,0,,{URL},user01,test-Password-01,"
    );
    let import = read(file.as_bytes());
    assert_eq!(
        fields(&import.rows[0]),
        ["site", "user01", "test-Password-01", URL, "memo", "a,b", ""]
    );
    assert_eq!(unmapped(&import), [("type", 1), ("reprompt", 1)]);
}

// Header of 1Password 8 (Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes):
// only third-party documentation to compare with, pwbuddy.com/export-formats/1password.
// https://support.1password.com/export/ lists the field names only, so both spellings
// are accepted.
#[test]
fn one_password() {
    for (url, otp) in [("Url", "OTPAuth"), ("Website", "One-time password")] {
        let file = format!(
            "Title,{url},Username,Password,{otp},Favorite,Archived,Tags,Notes\n\
             site,{URL},user01,test-Password-01,otpauth://totp/x,false,false,work,memo\n"
        );
        let import = read(file.as_bytes());
        assert_eq!(
            fields(&import.rows[0]),
            [
                "site",
                "user01",
                "test-Password-01",
                URL,
                "memo",
                "",
                "otpauth://totp/x"
            ]
        );
        assert_eq!(
            unmapped(&import),
            [("Favorite", 1), ("Archived", 1), ("Tags", 1)]
        );
    }
}

// Header: as `keepassxc-cli export -f csv` of KeePassXC 2.8.0 wrote it.
#[test]
fn keepassxc() {
    let file = format!(
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
         \"Root/work\",\"site\",\"user01\",\"a\"\"b,c\",\"{URL}\",\"line 1\nline 2\",\"\",\"0\",\"2026-01-01T00:00:00Z\",\"2026-01-01T00:00:00Z\"\n"
    );
    let import = read(file.as_bytes());
    assert_eq!(
        fields(&import.rows[0]),
        [
            "site",
            "user01",
            "a\"b,c",
            URL,
            "line 1\nline 2",
            "Root/work",
            ""
        ]
    );
    assert!(import.rows[0].totp.is_none());
    assert_eq!(
        unmapped(&import),
        [("Icon", 1), ("Last Modified", 1), ("Created", 1)]
    );
}

#[test]
fn manual_mapping() {
    let mapping = Mapping {
        title: Some(1),
        password: Some(0),
        username: Some(9),
        ..Mapping::default()
    };
    let columns = Columns::Manual {
        mapping,
        has_header: false,
    };
    let import = parse(b"test-Password-01,site,left over\n", None, &columns, &[]).unwrap();
    assert_eq!(
        fields(&import.rows[0]),
        ["site", "", "test-Password-01", "", "", "", ""]
    );
    assert_eq!(import.rows[0].row, 1);
    assert!(import.header.is_empty());
    assert_eq!((import.columns, import.mapping.title), (3, Some(1)));
    assert_eq!(import.unmapped[0].column, 2);

    let columns = Columns::Manual {
        mapping: Mapping::default(),
        has_header: true,
    };
    let import = parse("帳,密\na,b\n".as_bytes(), None, &columns, &[]).unwrap();
    assert_eq!(
        import.header.iter().map(|h| h.as_str()).collect::<Vec<_>>(),
        ["帳", "密"]
    );
    assert_eq!(unmapped(&import), [("帳", 1), ("密", 1)]);
}

#[test]
fn unknown_header_is_refused() {
    assert_eq!(error(b"a,b\n1,2\n", None), Some(ImportError::UnknownHeader));
    assert_eq!(error(b"", None), Some(ImportError::UnknownHeader));
}

#[test]
fn flags() {
    let file = "title,username,password,url,notes\n\
                t,u,pa ss~!,x,\n\
                t,u,密碼,x,\n\
                a,u,{REF:P@I:1},,=cmd\n\
                b,,p,,\u{1}\n\
                c,u,,,{title}\n\
                ,,,,\n";
    let import = read(file.as_bytes());
    let f: Vec<_> = import.rows.iter().map(|r| &r.flags).collect();
    assert_eq!(f.len(), 6);
    assert!(!f[0].unusual_password && f[1].unusual_password);
    assert!(f[0].duplicate_in_file && f[1].duplicate_in_file && !f[2].duplicate_in_file);
    assert!(!f[0].repeated && !f[2].repeated);
    assert!(f[2].placeholder && f[4].placeholder && !f[0].placeholder);
    assert!(f[3].unstorable && f[3].missing_username && !f[2].unstorable);
    assert!(f[4].missing_password && !f[4].missing_title);
    assert!(f[5].missing_title && f[5].missing_username && f[5].missing_password);
    // nothing is interpreted
    assert_eq!(import.rows[2].notes.as_str(), "=cmd");
    assert_eq!(import.rows[2].password.as_str(), "{REF:P@I:1}");
}

#[test]
fn characters_xml_cannot_store() {
    for (text, bad) in [
        ("\t\r\n", false),
        ("\0", true),
        ("\u{b}", true),
        ("\u{fffe}", true),
        ("\u{ffff}", true),
        ("\u{fffd}😀", false),
    ] {
        let file = format!("title,password\nt,\"{text}\"\n");
        assert_eq!(
            read(file.as_bytes()).rows[0].flags.unstorable,
            bad,
            "{text:?}"
        );
    }
}

#[test]
fn only_an_exact_repeat_is_marked_as_repeated() {
    let file = b"Group,Title,Username,Password,URL,Notes,TOTP\ng,a,u,p,v,n,s\ng,a,u,q,v,n,s\ng,a,u,p,v,n,t\ng,a,u,p,v,m,s\nh,a,u,p,v,n,s\ng,a,u,p,v,n,s\n";
    let rows = read(file).rows;
    assert_eq!(rows.len(), 6);
    assert!(rows.iter().all(|r| r.flags.duplicate_in_file));
    assert_eq!(
        rows.iter()
            .filter(|r| r.flags.repeated)
            .map(|r| r.row)
            .collect::<Vec<_>>(),
        [7]
    );
}

#[test]
fn duplicates_of_existing_entries() {
    let existing = [("site", "user01", URL)];
    let file = format!("name,url,username,password\nsite,{URL},user01,p\nsite,{URL},user02,p\n");
    let import = parse(file.as_bytes(), None, &Columns::Auto, &existing).unwrap();
    assert!(import.rows[0].flags.duplicate_existing);
    assert!(!import.rows[1].flags.duplicate_existing);
    assert!(!import.rows[0].flags.duplicate_in_file);
}

#[test]
fn extra_and_missing_cells() {
    let import = read(b"title,password\nonly\nt,p,surplus\n");
    assert!(import.rows[0].flags.missing_password);
    assert_eq!(import.unmapped[0].column, 2);
    assert_eq!(import.unmapped[0].rows, 1);
}

fn utf16(text: &str, big: bool, bom: bool) -> Vec<u8> {
    let bom = bom.then_some(0xfeff);
    bom.into_iter()
        .chain(text.encode_utf16())
        .flat_map(|u| {
            if big {
                u.to_be_bytes()
            } else {
                u.to_le_bytes()
            }
        })
        .collect()
}

#[test]
fn encodings_are_detected() {
    let traditional = "title,password\n公司系統功能,test-Password-01\n";
    let simplified = "title,password\n公司系统测试,test-Password-01\n";
    let (big5, _, lossy) = encoding_rs::BIG5.encode(traditional);
    assert!(!lossy);
    let (gb, _, _) = encoding_rs::GB18030.encode(simplified);
    let cases: [(Vec<u8>, Encoding, &str); 8] = [
        (traditional.as_bytes().to_vec(), Encoding::Utf8, traditional),
        (
            format!("\u{feff}{traditional}").into_bytes(),
            Encoding::Utf8,
            traditional,
        ),
        (
            utf16(traditional, false, true),
            Encoding::Utf16Le,
            traditional,
        ),
        (
            utf16(traditional, true, true),
            Encoding::Utf16Be,
            traditional,
        ),
        (
            utf16(traditional, false, false),
            Encoding::Utf16Le,
            traditional,
        ),
        (
            utf16(traditional, true, false),
            Encoding::Utf16Be,
            traditional,
        ),
        (big5.into_owned(), Encoding::Big5, traditional),
        (gb.into_owned(), Encoding::Gb18030, simplified),
    ];
    for (bytes, encoding, text) in cases {
        let import = read(&bytes);
        assert!(
            import.encoding == encoding,
            "{encoding:?} read as {:?}",
            import.encoding
        );
        let title = text.lines().nth(1).unwrap().split(',').next().unwrap();
        assert_eq!(import.rows[0].title.as_str(), title);
        // the override gives the same result, BOM or not
        let again = parse(&bytes, Some(encoding), &Columns::Auto, &[]).unwrap();
        assert_eq!(again.rows[0].title.as_str(), title);
    }
}

/// Without its mark, UTF-16 can be taken for the other kind.
#[test]
fn utf16_without_its_mark_is_only_a_guess() {
    for big in [false, true] {
        let bytes = utf16("title,password\n甲,x-Password-1\n", big, false);
        assert!(read(&bytes).guessed);
        let bytes = utf16("title,password\n甲,x-Password-1\n", big, true);
        assert!(!read(&bytes).guessed);
    }
}

#[test]
fn chinese_is_told_apart_by_its_characters() {
    let big5 = [
        "銀行網站",
        "管理員",
        "檔案伺服器",
        "路由器",
        "公司信箱",
        "人事",
    ];
    let gb = ["服务器管理员", "网络设备", "邮箱账号", "数据库（镕基）"];
    let texts = big5.iter().map(|t| (t, Encoding::Big5));
    for (text, encoding) in texts.chain(gb.iter().map(|t| (t, Encoding::Gb18030))) {
        let csv = format!("title,password\n{text},x-Password-1\n");
        let codec = match encoding {
            Encoding::Big5 => encoding_rs::BIG5,
            _ => encoding_rs::GB18030,
        };
        let (bytes, _, lossy) = codec.encode(&csv);
        assert!(!lossy, "{text}");
        let import = read(&bytes);
        assert_eq!(import.rows[0].title.as_str(), *text);
        assert!(import.encoding == encoding, "{text}");
    }
    assert!(!read("title,password\n銀行,x\n".as_bytes()).guessed);
    // Nothing speaks for either: Big5.
    for text in ["備註", "測試", "監視器", "請假"] {
        let csv = format!("title,password\n{text},x\n");
        let import = read(&encoding_rs::BIG5.encode(&csv).0);
        assert_eq!(import.rows[0].title.as_str(), text);
        assert!(import.guessed);
    }
    // These bytes are valid UTF-8 as well, which only the user can tell.
    for text in ["学校", "医院", "证券"] {
        let csv = format!("title,password\n{text},x\n");
        let bytes = encoding_rs::GB18030.encode(&csv).0;
        assert!(read(&bytes).guessed, "{text}");
        let chosen = parse(&bytes, Some(Encoding::Gb18030), &Columns::Auto, &[]);
        assert_eq!(chosen.unwrap().rows[0].title.as_str(), text);
    }
    assert!(!read(b"title,password\nmail,x\n").guessed);
    let (bytes, _, _) = encoding_rs::BIG5.encode("title,password\n銀行網站,x\n");
    assert!(read(&bytes).guessed);
    let chosen = parse(&bytes, Some(Encoding::Big5), &Columns::Auto, &[]);
    assert!(!chosen.unwrap().guessed);
}

#[test]
fn undecodable_bytes_name_the_row() {
    let row = |row| Some(ImportError::Undecodable { row });
    let mut wide = format!("password{}\n", ",".repeat(256)).into_bytes();
    wide.extend(b"\xff,p\n");
    assert_eq!(error(&wide, Some(Encoding::Utf8)), row(2));
    let twice = b"\xef\xbb\xbf\xef\xbb\xbf\"a\nb\xff";
    assert_eq!(error(twice, Some(Encoding::Utf8)), row(1));
    let utf8 = b"title,password\n\"two\nlines\",p\n\nbad\xff,p\n";
    assert_eq!(error(utf8, Some(Encoding::Utf8)), row(4));
    assert_eq!(error(b"title,password\na,b\n\xff\xff,p\n", None), row(3));
    assert_eq!(error(b"\xef\xbb\xbftitle,password\n\xff,p\n", None), row(2));
    let mut odd = utf16("title,password\na,b\n", false, true);
    odd.push(0x41);
    assert_eq!(error(&odd, None), row(3));
    // a replacement character that is really in the file is not an error
    assert!(error("title,password\n\u{fffd},p\n".as_bytes(), None).is_none());
}

#[test]
fn unterminated_quote_is_refused() {
    let file = b"title,password\na,\"b\nc,d\n";
    assert_eq!(
        error(file, None),
        Some(ImportError::UnterminatedQuote { row: 2 })
    );
    assert!(error(b"title,password\na\"b,c\"\"\n", None).is_none());
}

#[test]
fn limits() {
    let rows = |n: usize| format!("password\n{}", "p\n".repeat(n));
    assert_eq!(read(rows(20_000).as_bytes()).rows.len(), 20_000);
    assert_eq!(
        error(rows(20_001).as_bytes(), None),
        Some(ImportError::TooManyRows)
    );
    let wide = |n: usize| format!("password{}\n", ",".repeat(n - 1));
    assert!(error(wide(256).as_bytes(), None).is_none());
    assert_eq!(
        error(wide(257).as_bytes(), None),
        Some(ImportError::TooManyColumns)
    );
    let mut big = b"password\n".to_vec();
    big.resize(16 * 1024 * 1024, b'a');
    assert!(error(&big, None).is_none());
    big.push(b'a');
    assert_eq!(error(&big, None), Some(ImportError::TooLarge));
}

// Deterministic random input: parsing must only ever return, and keep row numbers rising.
#[test]
fn fuzz_csv() {
    let pieces: [&[u8]; 16] = [
        b"title",
        b"password",
        b",",
        b",",
        b"\n",
        b"\r",
        b"\"",
        b"\"",
        b"a",
        b"{REF:",
        b" ",
        b"\0",
        b"\xff",
        b"\xfe",
        b"\xa4",
        "密".as_bytes(),
    ];
    let encodings = [
        None,
        Some(Encoding::Utf16Le),
        Some(Encoding::Big5),
        Some(Encoding::Gb18030),
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    for i in 0..40_000 {
        let mut bytes = if i % 2 == 0 {
            b"title,password\n".to_vec()
        } else {
            Vec::new()
        };
        for _ in 0..next(60) {
            bytes.extend_from_slice(pieces[next(pieces.len())]);
        }
        if let Ok(import) = parse(&bytes, encodings[next(4)], &Columns::Auto, &[]) {
            assert!(import.rows.windows(2).all(|w| w[0].row < w[1].row));
        }
    }
}

// The CSV reader drops a leading U+FEFF of its own, which must not hide a quote.
#[test]
fn repeated_byte_order_mark() {
    let file = "\u{feff}\u{feff}\"title\",password\na,p\n";
    assert_eq!(read(file.as_bytes()).rows[0].title.as_str(), "a");
    let open = "\u{feff}\u{feff}\"title,password\na,p\n";
    assert_eq!(
        error(open.as_bytes(), None),
        Some(ImportError::UnterminatedQuote { row: 1 })
    );
}

// Every record the CSV reader sees must come out, and a quote left open must never pass.
#[test]
fn fuzz_no_record_is_lost() {
    let pieces = [
        "a", "b", ",", "\n", "\r", "\r\n", "\"", "\"", " ", "\u{feff}",
    ];
    let columns = Columns::Manual {
        mapping: Mapping::default(),
        has_header: false,
    };
    let mut state = 0x6a09_e667_f3bc_c908u64;
    let mut next = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    for _ in 0..40_000 {
        let text: String = (0..next(24)).map(|_| pieces[next(pieces.len())]).collect();
        let Ok(import) = parse(text.as_bytes(), Some(Encoding::Utf8), &columns, &[]) else {
            continue;
        };
        let records = |text: &str| {
            csv::ReaderBuilder::new()
                .has_headers(false)
                .flexible(true)
                .from_reader(text.trim_start_matches('\u{feff}').as_bytes())
                .records()
                .count()
        };
        assert_eq!(import.rows.len(), records(&text), "{text:?}");
        assert_eq!(
            records(&format!("{text}\nz")),
            import.rows.len() + 1,
            "{text:?}"
        );
    }
}
