use vault_core::placeholder::contains;

#[test]
fn every_listed_form_is_found() {
    let mut forms: Vec<String> = [
        "TITLE", "USERNAME", "PASSWORD", "NOTES", "TOTP", "TIMEOTP", "URL", "UUID", "DB_DIR",
    ]
    .iter()
    .map(|n| format!("{{{n}}}"))
    .collect();
    for part in [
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
    ] {
        forms.push(format!("{{URL:{part}}}"));
    }
    for part in ["SIMPLE", "YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND"] {
        forms.push(format!("{{DT_{part}}}"));
        forms.push(format!("{{DT_UTC_{part}}}"));
    }
    for prefixed in [
        "{S:field}",
        "{REF:P@I:0123}",
        "{T-CONV:/a/UPPER/}",
        "{T-REPLACE-RX:/a/b/c/}",
    ] {
        forms.push(prefixed.to_string());
    }
    for form in &forms {
        assert!(contains(form), "{form}");
        assert!(contains(&form.to_ascii_lowercase()), "lower {form}");
        assert!(contains(&format!("密碼 x{{3}}{form} y")), "embedded {form}");
    }
}

#[test]
fn ordinary_braces_are_text() {
    for text in [
        "",
        "{",
        "}",
        "{}",
        "x{3}y",
        "{TITLE",
        "TITLE}",
        "{ TITLE}",
        "{TITLE }",
        "{TITLES}",
        "{USER}",
        "{URL:}",
        "{URL:HOSTS}",
        "{URL:HOST",
        "{URL-HOST}",
        "{DT_}",
        "{DT_UTC_}",
        "{DT_WEEK}",
        "{DT_UTC}",
        "{S}",
        "{REF}",
        "{T-CONV}",
        "{T-REPLACE:a}",
        "S:x",
        "｛TITLE｝",
        "{ＴＩＴＬＥ}",
        "{TİTLE}",
    ] {
        assert!(!contains(text), "{text}");
    }
}

// The four open-ended forms are refused as soon as they start, closed or not.
#[test]
fn open_ended_forms_need_no_closing_brace() {
    for text in ["{S:", "{ref:P@T:x", "a{T-CONV:", "{t-replace-rx:/"] {
        assert!(contains(text), "{text}");
    }
}

#[test]
fn a_later_brace_is_still_examined() {
    assert!(contains("{{TITLE}}"));
    assert!(contains("{x}{UUID}"));
}
