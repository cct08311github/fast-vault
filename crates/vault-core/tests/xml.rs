//! The node tree: exact round trip, protected values in document order, limits.
use vault_core::error::{Error, Result};
use vault_core::random::SystemRandom;
use vault_core::seal::{Sealed, Sealer};
use vault_core::xml::{self, Element, Node};

fn parse(sealer: &Sealer, text: &str) -> Result<Element> {
    xml::parse(text.as_bytes(), &mut |c| Ok(sealer.seal(&c)))
}

fn write(sealer: &Sealer, root: &Element) -> Result<String> {
    let bytes = xml::write(root, &mut |s: &Sealed| sealer.open(s))?;
    Ok(String::from_utf8(bytes.to_vec()).unwrap())
}

fn sealer() -> Sealer {
    Sealer::new(&mut SystemRandom).unwrap()
}

fn body(out: &str) -> &str {
    out.split_once("?>").unwrap().1.trim_start()
}

fn round_trip(text: &str) -> String {
    let s = sealer();
    let out = write(&s, &parse(&s, text).unwrap()).unwrap();
    let again = write(&s, &parse(&s, &out).unwrap()).unwrap();
    assert_eq!(out, again);
    body(&out).to_owned()
}

#[test]
fn keeps_order_attributes_comments_and_unknown_nodes() {
    let text = "<a z=\"1\" b=\"2\"><!--note--><Unknown x=\"&lt;&quot;&amp;&#x9;&#xA;&#xD;\"><deep/></Unknown><![CDATA[<raw>&]]><?pi data?>中文</a>";
    assert_eq!(round_trip(text), text);
}

#[test]
fn leaf_text_is_exact() {
    let text = "<a><v>  lead and trail \t\n&#xD;&lt;&gt;&amp; </v><w>   </w></a>";
    assert_eq!(round_trip(text), text);
    let s = sealer();
    let root = parse(&s, text).unwrap();
    assert_eq!(
        root.child("v").unwrap().text(),
        "  lead and trail \t\n\r<>& "
    );
    assert_eq!(root.child("w").unwrap().text(), "   ");
}

#[test]
fn drops_only_indentation_and_normalises_line_ends() {
    let text = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\r\n<a>\r\n\t<b>x\r\ny\rz&apos;&#65;</b><?p a\r\nb\rc?>\r\n\t<c />\r\n</a>\r\n";
    assert_eq!(round_trip(text), "<a><b>x\ny\nz'A</b><?p a\nb\nc?><c/></a>");
}

#[test]
fn protected_values_are_opened_in_document_order() {
    // Base64 of the bytes "1", "22", "" and "333".
    let text = "<a><h><v Protected=\"True\">MQ==</v></h><Odd Protected=\"True\">MjI=</Odd><v Protected=\"True\" /><v Protected=\"True\"> MzMz </v><v Protected=\"False\">MQ==</v></a>";
    let s = sealer();
    let mut seen = Vec::new();
    let root = xml::parse(text.as_bytes(), &mut |c| {
        seen.push(c.to_vec());
        Ok(s.seal(&c))
    })
    .unwrap();
    assert_eq!(
        seen,
        [b"1".to_vec(), b"22".to_vec(), vec![], b"333".to_vec()]
    );
    let odd = root.child("Odd").unwrap();
    assert_eq!(*s.open(odd.sealed.as_ref().unwrap()), b"22");
    assert!(odd.children.is_empty());

    let mut written = Vec::new();
    let out = xml::write(&root, &mut |v: &Sealed| {
        let plain = s.open(v);
        written.push(plain.to_vec());
        plain
    })
    .unwrap();
    assert_eq!(written, seen);
    assert!(String::from_utf8_lossy(&out).contains("<v Protected=\"True\">MzMz</v>"));
}

#[test]
fn protected_values_may_hold_any_bytes() {
    let s = sealer();
    let mut root = Element::new("a");
    root.children.push(Node::Element(Element::protected(
        "v",
        s.seal(&[0, 1, b'\r', 0xff]),
    )));
    let back = parse(&s, &write(&s, &root).unwrap()).unwrap();
    assert_eq!(
        *s.open(back.child("v").unwrap().sealed.as_ref().unwrap()),
        [0, 1, b'\r', 0xff]
    );
}

#[test]
fn refuses_bad_input() {
    let bad = [
        "",
        "  ",
        "text",
        "<a>",
        "<a></b>",
        "</a>",
        "<a/><b/>",
        "<a/>tail",
        "&amp;<a/>",
        "<a>&nbsp;</a>",
        "<a>&#0;</a>",
        "<a>&#1;</a>",
        "<a>&#xD800;</a>",
        "<a>\u{1}</a>",
        "<a>&</a>",
        "<a x=\"&nbsp;\"/>",
        "<a x=\"1\" x=\"2\"/>",
        "<a x=1/>",
        "<a x=\"&#1;\"/>",
        "<!DOCTYPE a><a/>",
        "<!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;</a>",
        "<a><!DOCTYPE a></a>",
        "<!--c--><a/>",
        "<a/><!--c-->",
        "<a><?xml version=\"1.0\"?></a>",
        "<?xml version=\"1.0\" encoding=\"latin1\"?><a/>",
        "<a><!-- -- --></a>",
        "<1a/>",
        "<a\"b/>",
        "<a Protected=\"True\">!!</a>",
        "<a Protected=\"True\"><b/></a>",
        "<a Protected=\"True\"><!--c-->MQ==</a>",
    ];
    let s = sealer();
    for text in bad {
        assert!(parse(&s, text).is_err(), "{text:?}");
    }
    assert!(xml::parse(b"<a>\xff</a>", &mut |c| Ok(s.seal(&c))).is_err());
}

#[test]
fn depth_element_and_attribute_limits() {
    let s = sealer();
    let deep = |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
    let root = parse(&s, &deep(64)).unwrap();
    assert!(write(&s, &root).is_ok());
    assert_eq!(parse(&s, &deep(65)).err(), Some(Error::TooLarge));
    assert_eq!(
        parse(&s, &"<a>".repeat(1_000_000)).err(),
        Some(Error::TooLarge)
    );

    let many = |n: usize| format!("<a>{}</a>", "<b/>".repeat(n - 1));
    assert!(parse(&s, &many(500_000)).is_ok());
    assert_eq!(parse(&s, &many(500_001)).err(), Some(Error::TooLarge));

    let attrs = |n: usize| {
        let list: String = (0..n).map(|i| format!(" a{i}=\"\"")).collect();
        format!("<a{list}/>")
    };
    assert!(parse(&s, &attrs(256)).is_ok());
    assert_eq!(parse(&s, &attrs(257)).err(), Some(Error::TooLarge));

    let mut tall = Element::new("a");
    for _ in 0..64 {
        let mut outer = Element::new("a");
        outer.children.push(Node::Element(tall));
        tall = outer;
    }
    assert_eq!(write(&s, &tall).err(), Some(Error::TooLarge));
}

#[test]
fn write_never_strips_or_emits_unreadable_content() {
    let s = sealer();
    let with = |node: Node| {
        let mut root = Element::new("a");
        root.children.push(node);
        write(&s, &root).err()
    };
    for node in [
        Node::Text("nul\0".into()),
        Node::Text("bell\u{7}".into()),
        Node::Text("\u{fffe}".into()),
        Node::CData("]]>".into()),
        Node::CData("\r".into()),
        Node::Comment("a--b".into()),
        Node::Comment("a-".into()),
        Node::Pi("a?>".into()),
        Node::Element(Element::new("not a name")),
    ] {
        assert_eq!(with(node), Some(Error::BadXml));
    }
    let mut root = Element::protected("a", s.seal(b"x"));
    root.attributes.clear();
    assert_eq!(write(&s, &root).err(), Some(Error::BadXml));
    let mut root = Element::new("a");
    root.attributes.push(("Protected".into(), "True".into()));
    assert_eq!(write(&s, &root).err(), Some(Error::BadXml));
    root.attributes = vec![("x".into(), "1".into()), ("x".into(), "2".into())];
    assert_eq!(write(&s, &root).err(), Some(Error::BadXml));
}

#[test]
fn debug_output_shows_no_content() {
    let s = sealer();
    let root = parse(&s, "<a t=\"user01\"><b>user01</b></a>").unwrap();
    assert!(!format!("{root:?} {:?}", root.children).contains("user01"));
}
