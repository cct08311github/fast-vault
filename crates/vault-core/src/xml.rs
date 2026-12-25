//! The whole KDBX XML document as an ordered tree, so that nodes we do not
//! know are written back unchanged.
use std::fmt;

use base64ct::{Base64, Encoding};
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::seal::{Sealed, Sealer};

const MAX_DEPTH: usize = 64;
const MAX_ELEMENTS: usize = 500_000;
// Far above any real file; the duplicate check in the parser is quadratic.
const MAX_ATTRIBUTES: usize = 256;
pub(crate) const MAX_XML: usize = 64 << 20;

#[derive(Clone)]
pub struct Element {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
    /// The content of a `Protected="True"` element; it then has no children.
    pub sealed: Option<Sealed>,
}

#[derive(Clone)]
pub enum Node {
    Element(Element),
    Text(String),
    CData(String),
    Comment(String),
    Pi(String),
}

// Names and contents are vault data.
impl fmt::Debug for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Element(..)")
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Node(..)")
    }
}

impl Element {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            attributes: Vec::new(),
            children: Vec::new(),
            sealed: None,
        }
    }

    pub fn protected(name: &str, sealed: Sealed) -> Self {
        let mut element = Self::new(name);
        element.attributes.push(("Protected".into(), "True".into()));
        element.sealed = Some(sealed);
        element
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        let found = self.attributes.iter().find(|a| a.0 == name);
        found.map(|a| a.1.as_str())
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            _ => None,
        })
    }

    pub fn child(&self, name: &str) -> Option<&Element> {
        self.elements().find(|e| e.name == name)
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut Element> {
        self.children.iter_mut().find_map(|n| match n {
            Node::Element(e) if e.name == name => Some(e),
            _ => None,
        })
    }

    /// The unprotected text directly inside this element.
    pub fn text(&self) -> String {
        let parts = self.children.iter().filter_map(|n| match n {
            Node::Text(t) | Node::CData(t) => Some(t.as_str()),
            _ => None,
        });
        parts.collect()
    }

    pub fn text_of(&self, child: &str) -> Option<String> {
        self.child(child).map(Element::text)
    }

    pub fn with_text(name: &str, text: &str) -> Self {
        let mut element = Self::new(name);
        element.set_content(text);
        element
    }

    pub fn with(name: &str, children: impl IntoIterator<Item = Element>) -> Self {
        let mut element = Self::new(name);
        children.into_iter().for_each(|c| element.push(c));
        element
    }

    pub fn push(&mut self, child: Element) {
        self.children.push(Node::Element(child));
    }

    /// Replaces everything inside with unprotected text.
    fn set_content(&mut self, text: &str) {
        self.sealed = None;
        self.attributes.retain(|(name, _)| name != "Protected");
        self.children.clear();
        if !text.is_empty() {
            self.children.push(Node::Text(text.to_owned()));
        }
    }

    /// Sets the text of the first child of that name, adding it if needed.
    pub fn set_text(&mut self, child: &str, text: &str) {
        match self.child_mut(child) {
            Some(e) => e.set_content(text),
            None => self.push(Self::with_text(child, text)),
        }
    }

    /// Removes the child elements that `gone` picks.
    pub fn remove_elements(&mut self, mut gone: impl FnMut(&Element) -> bool) {
        self.children
            .retain(|n| !matches!(n, Node::Element(e) if gone(e)));
    }

    pub fn elements_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            _ => None,
        })
    }

    /// Whether it can be written, as the top element, within the limits.
    pub(crate) fn fits(&self) -> bool {
        fn count(e: &Element, depth: usize, left: &mut usize) -> bool {
            if depth > MAX_DEPTH || *left == 0 {
                return false;
            }
            *left -= 1;
            e.elements().all(|c| count(c, depth + 1, left))
        }
        count(self, 1, &mut MAX_ELEMENTS.clone())
    }

    fn is_marked_protected(&self) -> bool {
        // As KeePassXC reads it; missing one would shift the stream for the rest.
        self.attribute("Protected")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    }
}

pub(crate) fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

fn check_chars(s: &str) -> Result<()> {
    if s.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(Error::BadXml)
    }
}

fn check_name(name: &str) -> Result<()> {
    let start = |c: char| c.is_ascii_alphabetic() || c == '_' || c == ':' || !c.is_ascii();
    let rest = |c: char| start(c) || c.is_ascii_digit() || c == '-' || c == '.';
    let mut chars = name.chars();
    if chars.next().is_some_and(start) && chars.all(rest) {
        check_chars(name)
    } else {
        Err(Error::BadXml)
    }
}

fn blank(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

/// Receives the ciphertext of each protected element, in document order.
pub type Unprotect<'a> = dyn FnMut(Zeroizing<Vec<u8>>) -> Result<Sealed> + 'a;
/// Returns the ciphertext for each protected element, in document order.
pub type Protect<'a> = dyn FnMut(&Sealed) -> Zeroizing<Vec<u8>> + 'a;

pub fn parse(data: &[u8], unprotect: &mut Unprotect<'_>) -> Result<Element> {
    let text = std::str::from_utf8(data).map_err(|_| Error::BadXml)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    let config = reader.config_mut();
    config.expand_empty_elements = true;
    config.check_comments = true;

    let mut stack: Vec<Element> = Vec::new();
    let mut root = None;
    let mut count = 0;
    let mut first = true;
    loop {
        let event = reader.read_event().map_err(|_| Error::BadXml)?;
        match event {
            Event::Decl(decl) if first => {
                if let Some(encoding) = decl.encoding() {
                    let encoding = encoding.map_err(|_| Error::BadXml)?;
                    if !encoding.eq_ignore_ascii_case("utf-8") {
                        return Err(Error::BadXml);
                    }
                }
            }
            Event::Start(start) => {
                if root.is_some() {
                    return Err(Error::BadXml);
                }
                count += 1;
                if stack.len() == MAX_DEPTH || count > MAX_ELEMENTS {
                    return Err(Error::TooLarge);
                }
                stack.push(open_element(&start)?);
            }
            Event::End(_) => {
                let mut element = stack.pop().ok_or(Error::BadXml)?;
                close_element(&mut element, unprotect)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(Node::Element(element)),
                    None => root = Some(element),
                }
            }
            Event::Text(t) => {
                let t = t.xml10_content();
                check_chars(&t)?;
                match stack.last_mut() {
                    Some(parent) => push_text(parent, &t),
                    None if blank(&t) => {}
                    None => return Err(Error::BadXml),
                }
            }
            Event::GeneralRef(r) => {
                let c = match r.resolve_char_ref().map_err(|_| Error::BadXml)? {
                    Some(c) if is_xml_char(c) => c,
                    Some(_) => return Err(Error::BadXml),
                    None => match &*r {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => return Err(Error::BadXml),
                    },
                };
                let parent = stack.last_mut().ok_or(Error::BadXml)?;
                push_text(parent, c.encode_utf8(&mut [0; 4]));
            }
            // Outside the root these could not be kept, so they are refused.
            Event::CData(t) => push_node(&mut stack, Node::CData, &t.xml10_content())?,
            Event::Comment(t) => push_node(&mut stack, Node::Comment, &t.xml10_content())?,
            Event::PI(t) => {
                let t = std::str::from_utf8(t.as_ref().as_ref()).map_err(|_| Error::BadXml)?;
                let t = t.replace("\r\n", "\n").replace('\r', "\n");
                push_node(&mut stack, Node::Pi, &t)?;
            }
            Event::Eof => break,
            _ => return Err(Error::BadXml),
        }
        first = false;
    }
    match root {
        Some(root) if stack.is_empty() => Ok(root),
        _ => Err(Error::BadXml),
    }
}

fn open_element(start: &BytesStart<'_>) -> Result<Element> {
    check_name(start.name().0)?;
    let mut element = Element::new(start.name().0);
    for attribute in start.attributes() {
        if element.attributes.len() == MAX_ATTRIBUTES {
            return Err(Error::TooLarge);
        }
        let attribute = attribute.map_err(|_| Error::BadXml)?;
        check_name(attribute.key.0)?;
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| Error::BadXml)?;
        check_chars(&value)?;
        element
            .attributes
            .push((attribute.key.0.to_owned(), value.into_owned()));
    }
    Ok(element)
}

fn close_element(element: &mut Element, unprotect: &mut Unprotect<'_>) -> Result<()> {
    if element.is_marked_protected() {
        let mut encoded = Zeroizing::new(String::new());
        for node in &element.children {
            match node {
                Node::Text(t) | Node::CData(t) => {
                    encoded.extend(t.chars().filter(|c| !c.is_ascii_whitespace()));
                }
                _ => return Err(Error::BadXml),
            }
        }
        let cipher = Base64::decode_vec(&encoded).map_err(|_| Error::BadXml)?;
        element.children.clear();
        element.sealed = Some(unprotect(Zeroizing::new(cipher))?);
    } else if element.elements().next().is_some() {
        element
            .children
            .retain(|n| !matches!(n, Node::Text(t) if blank(t)));
    }
    Ok(())
}

fn push_text(parent: &mut Element, text: &str) {
    match parent.children.last_mut() {
        Some(Node::Text(t)) => t.push_str(text),
        _ => parent.children.push(Node::Text(text.to_owned())),
    }
}

fn push_node(stack: &mut [Element], node: fn(String) -> Node, text: &str) -> Result<()> {
    check_chars(text)?;
    let parent = stack.last_mut().ok_or(Error::BadXml)?;
    parent.children.push(node(text.to_owned()));
    Ok(())
}

pub fn write(root: &Element, protect: &mut Protect<'_>) -> Result<Zeroizing<Vec<u8>>> {
    let mut writer = Writer {
        out: Zeroizing::new(Vec::new()),
        count: 0,
        protect,
    };
    writer.put("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n")?;
    writer.element(root, 1)?;
    Ok(writer.out)
}

struct Writer<'a, 'b> {
    out: Zeroizing<Vec<u8>>,
    count: usize,
    protect: &'a mut Protect<'b>,
}

impl Writer<'_, '_> {
    fn put(&mut self, s: &str) -> Result<()> {
        if self.out.len() + s.len() > MAX_XML {
            return Err(Error::TooLarge);
        }
        self.out.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn escaped(&mut self, s: &str, in_attribute: bool) -> Result<()> {
        check_chars(s)?;
        let mut done = 0;
        for (i, c) in s.char_indices() {
            let replacement = match c {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                // A literal CR would be read back as LF.
                '\r' => "&#xD;",
                '"' if in_attribute => "&quot;",
                '\t' if in_attribute => "&#x9;",
                '\n' if in_attribute => "&#xA;",
                _ => continue,
            };
            self.put(&s[done..i])?;
            self.put(replacement)?;
            done = i + c.len_utf8();
        }
        self.put(&s[done..])
    }

    /// Comments, CDATA and processing instructions have no escapes.
    fn verbatim(&mut self, open: &str, text: &str, close: &str) -> Result<()> {
        check_chars(text)?;
        let ambiguous = match close {
            "-->" => text.contains("--") || text.ends_with('-'),
            _ => text.contains(close),
        };
        if ambiguous || text.contains('\r') {
            return Err(Error::BadXml);
        }
        self.put(open)?;
        self.put(text)?;
        self.put(close)
    }

    fn element(&mut self, e: &Element, depth: usize) -> Result<()> {
        self.count += 1;
        if depth > MAX_DEPTH || self.count > MAX_ELEMENTS || e.attributes.len() > MAX_ATTRIBUTES {
            return Err(Error::TooLarge);
        }
        check_name(&e.name)?;
        self.put("<")?;
        self.put(&e.name)?;
        for (i, (name, value)) in e.attributes.iter().enumerate() {
            check_name(name)?;
            if e.attributes[..i].iter().any(|a| a.0 == *name) {
                return Err(Error::BadXml);
            }
            self.put(" ")?;
            self.put(name)?;
            self.put("=\"")?;
            self.escaped(value, true)?;
            self.put("\"")?;
        }
        // The mark and the sealed content must agree, or reading would differ.
        if e.sealed.is_some() != e.is_marked_protected()
            || (e.sealed.is_some() && !e.children.is_empty())
        {
            return Err(Error::BadXml);
        }
        let encoded = e.sealed.as_ref().map(|s| {
            let cipher = (self.protect)(s);
            Zeroizing::new(Base64::encode_string(&cipher))
        });
        if e.children.is_empty() && encoded.as_ref().is_none_or(|s| s.is_empty()) {
            return self.put("/>");
        }
        self.put(">")?;
        if let Some(encoded) = encoded {
            self.put(&encoded)?;
        }
        for node in &e.children {
            match node {
                Node::Element(child) => self.element(child, depth + 1)?,
                Node::Text(t) => self.escaped(t, false)?,
                Node::CData(t) => self.verbatim("<![CDATA[", t, "]]>")?,
                Node::Comment(t) => self.verbatim("<!--", t, "-->")?,
                Node::Pi(t) => self.verbatim("<?", t, "?>")?,
            }
        }
        self.put("</")?;
        self.put(&e.name)?;
        self.put(">")
    }
}

enum Content<'a> {
    Text(Zeroizing<String>),
    Other(&'a Node),
}

/// The children as they would be read back after writing.
fn content(e: &Element) -> Vec<Content<'_>> {
    let structured = e.elements().next().is_some();
    let mut out: Vec<Content<'_>> = Vec::new();
    for node in &e.children {
        match (node, out.last_mut()) {
            (Node::Text(t), Some(Content::Text(last))) => last.push_str(t),
            (Node::Text(t), _) => out.push(Content::Text(Zeroizing::new(t.clone()))),
            _ => out.push(Content::Other(node)),
        }
    }
    out.retain(|c| !matches!(c, Content::Text(t) if t.is_empty() || (structured && blank(t))));
    out
}

/// Equal in everything that is stored, comparing protected values opened.
pub(crate) fn same(a: &Element, sa: &Sealer, b: &Element, sb: &Sealer) -> bool {
    let sealed = match (&a.sealed, &b.sealed) {
        (Some(x), Some(y)) => sa.open(x).ct_eq(&sb.open(y)).into(),
        (None, None) => true,
        _ => false,
    };
    if !sealed || a.name != b.name || a.attributes != b.attributes {
        return false;
    }
    let (x, y) = (content(a), content(b));
    x.len() == y.len()
        && x.iter().zip(&y).all(|pair| match pair {
            (Content::Text(a), Content::Text(b)) => a == b,
            (Content::Other(a), Content::Other(b)) => match (a, b) {
                (Node::Element(a), Node::Element(b)) => same(a, sa, b, sb),
                (Node::CData(a), Node::CData(b))
                | (Node::Comment(a), Node::Comment(b))
                | (Node::Pi(a), Node::Pi(b)) => a == b,
                _ => false,
            },
            _ => false,
        })
}
