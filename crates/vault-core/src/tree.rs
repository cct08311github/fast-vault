//! Groups and entries in the XML tree. Only the nodes named here are touched;
//! everything else in an entry or group stays as another program wrote it.

use std::collections::{BTreeMap, BTreeSet};

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::clock;
use crate::error::{Error, Result};
use crate::kdbx::{Binary, Database};
use crate::meta::Id;
use crate::random::Random;
use crate::seal::Sealer;
use crate::xml::Element;

const NIL: Id = [0; 16];
const BIN_ICON: &str = "43";
/// What KeePass and KeePassXC use when the file does not say.
const HISTORY_ITEMS: usize = 10;

/// The five fields every entry has, and where the file says to protect them.
const STANDARD: [(&str, &str, bool); 5] = [
    ("Title", "ProtectTitle", false),
    ("UserName", "ProtectUserName", false),
    ("Password", "ProtectPassword", true),
    ("URL", "ProtectURL", false),
    ("Notes", "ProtectNotes", false),
];

/// An entry and where it is.
pub(crate) struct Placed<'a> {
    entry: &'a Element,
    group: Option<Id>,
    in_bin: bool,
}

/// One line of the list. Passwords are opened one at a time instead.
pub struct EntryInfo {
    pub id: Id,
    pub group: Id,
    pub title: Zeroizing<String>,
    pub username: Zeroizing<String>,
    pub url: Zeroizing<String>,
    pub modified: Option<i64>,
    pub in_bin: bool,
}

pub struct GroupInfo {
    pub id: Id,
    pub parent: Option<Id>,
    pub name: String,
    pub in_bin: bool,
}

/// What differs between two states of an entry: names only, no value.
#[derive(Debug, PartialEq, Eq)]
pub struct Changes {
    /// The standard fields first, in their usual order.
    pub fields: Vec<String>,
    pub attachments: bool,
}

pub struct FieldEdit<'a> {
    pub name: &'a str,
    /// `None` removes the field; a standard one becomes empty.
    pub value: Option<&'a str>,
    /// Only used for fields the user added; the file decides for the others.
    pub protected: bool,
}

fn id_of(e: &Element, name: &str) -> Option<Id> {
    let bytes = Base64::decode_vec(&e.text_of(name)?).ok()?;
    bytes.try_into().ok().filter(|id| *id != NIL)
}

fn id_text(id: &Id) -> String {
    Base64::encode_string(id)
}

pub(crate) fn new_id(rng: &mut dyn Random) -> Result<Id> {
    let mut id = NIL;
    while id == NIL {
        rng.fill(&mut id)?;
    }
    Ok(id)
}

/// Never give a record an id already claimed by another one. Treat a
/// collision in the generated values as a random source failure.
pub(crate) fn reserve_id(used: &mut BTreeSet<Id>, rng: &mut dyn Random) -> Result<Id> {
    let id = new_id(rng)?;
    used.insert(id).then_some(id).ok_or(Error::Random)
}

fn is(e: &Element, name: &str) -> bool {
    e.name == name
}

fn field<'a>(entry: &'a Element, name: &str) -> Option<&'a Element> {
    let named = |e: &&Element| is(e, "String") && e.text_of("Key").as_deref() == Some(name);
    entry.elements().find(named)?.child("Value")
}

fn open(value: &Element, sealer: &Sealer) -> Zeroizing<String> {
    let Some(sealed) = &value.sealed else {
        return Zeroizing::new(value.text());
    };
    let bytes = sealer.open(sealed);
    Zeroizing::new(match std::str::from_utf8(&bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
    })
}

// Of those with the same name the first counts, as on show.
fn first<T>(all: impl Iterator<Item = (String, T)>) -> BTreeMap<String, T> {
    all.fold(BTreeMap::new(), |mut first, (name, value)| {
        first.entry(name).or_insert(value);
        first
    })
}

fn strings(e: &Element) -> impl Iterator<Item = (String, Option<&Element>)> {
    let strings = e.elements().filter(|e| is(e, "String"));
    strings.filter_map(|e| Some((e.text_of("Key")?, e.child("Value"))))
}

/// Whether two entries hold the same attachments. One is opened only if
/// nothing else tells: they can be large.
fn same_files(mine: &Element, db: &Database, theirs: &Element, other: &Database) -> bool {
    let (mine, theirs) = (first(attached(mine, db)), first(attached(theirs, other)));
    mine.len() == theirs.len()
        && mine
            .iter()
            .zip(&theirs)
            .all(|((name, a), (other_name, b))| {
                name == other_name
                    && (std::ptr::eq(*a, *b)
                        || a.len() == b.len() && a.data(&db.sealer) == b.data(&other.sealer))
            })
}

fn modified(e: &Element) -> Option<i64> {
    clock::decode(&e.child("Times")?.text_of("LastModificationTime")?)
}

fn attached<'a>(
    entry: &'a Element,
    db: &'a Database,
) -> impl Iterator<Item = (String, &'a Binary)> {
    let all = entry.elements().filter(|e| is(e, "Binary"));
    all.filter_map(|e| {
        let number: usize = e.child("Value")?.attribute("Ref")?.parse().ok()?;
        Some((e.text_of("Key")?, db.binaries.get(number)?))
    })
}

/// Calls `f` for `group` and everything below, in document order. The flag
/// tells whether it lies in the recycle bin.
fn walk<'a>(
    group: &'a Element,
    parent: Option<&'a Element>,
    bin: Option<Id>,
    in_bin: bool,
    f: &mut dyn FnMut(&'a Element, Option<&'a Element>, bool),
) {
    let in_bin = in_bin || (bin.is_some() && id_of(group, "UUID") == bin);
    f(group, parent, in_bin);
    for e in group.elements() {
        match e.name.as_str() {
            "Entry" => f(e, Some(group), in_bin),
            "Group" => walk(e, Some(group), bin, in_bin, f),
            _ => {}
        }
    }
}

/// The element of that kind and id, `group` itself included.
fn find_mut<'a>(group: &'a mut Element, kind: &str, id: &Id) -> Option<&'a mut Element> {
    if is(group, kind) && id_of(group, "UUID") == Some(*id) {
        return Some(group);
    }
    group
        .elements_mut()
        .filter(|e| is(e, "Group") || is(e, kind))
        .find_map(|e| match e.name.as_str() {
            "Group" => find_mut(e, kind, id),
            _ => (id_of(e, "UUID") == Some(*id)).then_some(e),
        })
}

fn contains_id(e: &Element, id: &Id) -> bool {
    id_of(e, "UUID") == Some(*id)
        || e.elements()
            .filter(|e| is(e, "Group") || is(e, "Entry"))
            .any(|e| contains_id(e, id))
}

fn stamp(e: &mut Element, name: &str, now: i64) {
    if e.child("Times").is_none() {
        e.push(new_times(now));
    }
    if let Some(times) = e.child_mut("Times") {
        times.set_text(name, &clock::encode(now));
    }
}

fn new_times(now: i64) -> Element {
    let mut times = Element::new("Times");
    for name in [
        "LastModificationTime",
        "CreationTime",
        "LastAccessTime",
        "ExpiryTime",
        "LocationChanged",
    ] {
        times.set_text(name, &clock::encode(now));
    }
    times.set_text("Expires", "False");
    times.set_text("UsageCount", "0");
    times
}

pub(crate) fn new_group(id: &Id, name: &str, icon: &str, now: i64) -> Element {
    let mut group = Element::new("Group");
    group.set_text("UUID", &id_text(id));
    group.set_text("Name", name);
    group.set_text("Notes", "");
    group.set_text("IconID", icon);
    group.push(new_times(now));
    group.set_text("IsExpanded", "True");
    group
}

/// The attachment numbers used by an entry, its history or a whole group.
fn refs(e: &Element, out: &mut BTreeSet<usize>) {
    if is(e, "Binary") {
        let value = e.child("Value").and_then(|v| v.attribute("Ref"));
        out.extend(value.and_then(|r| r.parse::<usize>().ok()));
    }
    e.elements().for_each(|c| refs(c, out));
}

fn renumber(e: &mut Element, to: &BTreeMap<usize, usize>) {
    if is(e, "Binary")
        && let Some(value) = e.child_mut("Value")
    {
        for (name, value) in &mut value.attributes {
            if name == "Ref"
                && let Some(new) = value.parse().ok().and_then(|old| to.get(&old))
            {
                *value = new.to_string();
            }
        }
    }
    e.elements_mut().for_each(|c| renumber(c, to));
}

/// The fields of an entry, and whether each is protected.
fn names(entry: &Element) -> Vec<(String, bool)> {
    let strings = entry.elements().filter(|e| is(e, "String"));
    strings
        .filter_map(|e| Some((e.text_of("Key")?, e.child("Value")?.sealed.is_some())))
        .collect()
}

impl Database {
    /// The top group. Checked once, when a file is opened.
    fn top(&self) -> Result<&Element> {
        let root = self.root.child("Root").ok_or(Error::BadXml)?;
        let mut groups = root.elements().filter(|e| is(e, "Group"));
        match (groups.next(), groups.next()) {
            (Some(top), None) => Ok(top),
            _ => Err(Error::BadXml),
        }
    }

    fn top_mut(&mut self) -> Result<&mut Element> {
        let root = self.root.child_mut("Root").ok_or(Error::BadXml)?;
        root.child_mut("Group").ok_or(Error::BadXml)
    }

    pub(crate) fn check_shape(&self) -> Result<()> {
        self.root.child("Meta").ok_or(Error::BadXml)?;
        self.top().map(drop)
    }

    fn bin(&self) -> Option<Id> {
        id_of(self.root.child("Meta")?, "RecycleBinUUID")
    }

    fn visit<'a>(&'a self, f: &mut dyn FnMut(&'a Element, Option<&'a Element>, bool)) {
        if let Ok(top) = self.top() {
            walk(top, None, self.bin(), false, f);
        }
    }

    /// True if an entry or group has no usable id or one it shares.
    pub(crate) fn has_id_problem(&self) -> bool {
        let mut seen = BTreeSet::new();
        let mut problem = false;
        self.visit(&mut |e, _, _| {
            problem |= !id_of(e, "UUID").is_some_and(|id| seen.insert(id));
        });
        problem
    }

    /// A deletion record also claims its id during an import. Reusing it
    /// would cause the imported copy to look like the deleted original.
    pub(crate) fn reserved_ids(&self) -> BTreeSet<Id> {
        let mut ids = BTreeSet::new();
        self.visit(&mut |e, _, _| ids.extend(id_of(e, "UUID")));
        if let Some(deleted) = self
            .root
            .child("Root")
            .and_then(|r| r.child("DeletedObjects"))
        {
            ids.extend(deleted.elements().filter_map(|e| id_of(e, "UUID")));
        }
        ids
    }

    /// An explicitly recovered draft brings the original entry back.
    pub(crate) fn revive(
        &mut self,
        group: &Id,
        id: &Id,
        edits: &[FieldEdit],
        now: i64,
    ) -> Result<()> {
        if *id == NIL || contains_id(self.top()?, id) {
            return Err(Error::SelfCheck);
        }
        self.add_entry(group, id, edits, now)?;
        if let Some(deleted) = self
            .root
            .child_mut("Root")
            .and_then(|r| r.child_mut("DeletedObjects"))
        {
            deleted.remove_elements(|e| is(e, "DeletedObject") && id_of(e, "UUID") == Some(*id));
        }
        Ok(())
    }

    /// Gives every later duplicate a new id, together with its history, and
    /// removes the grants of all entries that shared one.
    pub(crate) fn repair_ids(&mut self, rng: &mut dyn Random) -> Result<()> {
        fn fix(
            e: &mut Element,
            seen: &mut BTreeSet<Id>,
            reserved: &mut BTreeSet<Id>,
            shared: &mut BTreeSet<Id>,
            rng: &mut dyn Random,
        ) -> Result<()> {
            let entry = is(e, "Entry");
            let id = id_of(e, "UUID");
            if !id.is_some_and(|id| seen.insert(id)) {
                shared.extend(id);
                let id = id_text(&reserve_id(reserved, rng)?);
                e.set_text("UUID", &id);
                if entry && let Some(history) = e.child_mut("History") {
                    let old = history.elements_mut().filter(|e| is(e, "Entry"));
                    old.for_each(|e| e.set_text("UUID", &id));
                }
            }
            if !entry {
                let inside = |e: &&mut Element| is(e, "Entry") || is(e, "Group");
                for child in e.elements_mut().filter(inside) {
                    fix(child, seen, reserved, shared, rng)?;
                }
            }
            Ok(())
        }
        let mut shared = BTreeSet::new();
        let mut reserved = self.reserved_ids();
        fix(
            self.top_mut()?,
            &mut Default::default(),
            &mut reserved,
            &mut shared,
            rng,
        )?;
        self.retain_grants(|id| !shared.contains(id))?;
        Ok(())
    }

    /// Entries that exist and are not in the recycle bin.
    pub(crate) fn live_entries(&self) -> BTreeSet<Id> {
        let mut live = BTreeSet::new();
        self.visit(&mut |e, _, in_bin| {
            if is(e, "Entry") && !in_bin {
                live.extend(id_of(e, "UUID"));
            }
        });
        live
    }

    pub fn entries(&self) -> Vec<EntryInfo> {
        let mut out = Vec::new();
        self.visit(&mut |e, parent, in_bin| {
            let ids = (id_of(e, "UUID"), parent.and_then(|p| id_of(p, "UUID")));
            if let (true, (Some(id), Some(group))) = (is(e, "Entry"), ids) {
                let text =
                    |name| field(e, name).map_or_else(Default::default, |v| open(v, &self.sealer));
                out.push(EntryInfo {
                    id,
                    group,
                    title: text("Title"),
                    username: text("UserName"),
                    url: text("URL"),
                    modified: modified(e),
                    in_bin,
                });
            }
        });
        out
    }

    pub fn groups(&self) -> Vec<GroupInfo> {
        let mut out = Vec::new();
        self.visit(&mut |e, parent, in_bin| {
            if let (true, Some(id)) = (is(e, "Group"), id_of(e, "UUID")) {
                out.push(GroupInfo {
                    id,
                    parent: parent.and_then(|p| id_of(p, "UUID")),
                    name: e.text_of("Name").unwrap_or_default(),
                    in_bin,
                });
            }
        });
        out
    }

    pub(crate) fn entry(&self, id: &Id) -> Option<&Element> {
        let mut found = None;
        self.visit(&mut |e, _, _| {
            if found.is_none() && is(e, "Entry") && id_of(e, "UUID") == Some(*id) {
                found = Some(e);
            }
        });
        found
    }

    /// All entries at once: finding them one by one takes a walk each.
    pub(crate) fn index(&self) -> BTreeMap<Id, Placed<'_>> {
        let mut all = BTreeMap::new();
        self.visit(&mut |entry, group, in_bin| {
            if let (true, Some(id)) = (is(entry, "Entry"), id_of(entry, "UUID")) {
                let group = group.and_then(|g| id_of(g, "UUID"));
                all.entry(id).or_insert(Placed {
                    entry,
                    group,
                    in_bin,
                });
            }
        });
        all
    }

    /// Whether fields, attachments and place of an entry are the same. Hidden
    /// or not counts, of the user's own fields; for the standard ones the file
    /// decides it.
    pub(crate) fn same_entry(&self, mine: &Placed, other: &Self, theirs: &Placed) -> bool {
        let fields = |e: &Element, sealer: &Sealer| {
            first(strings(e).map(|(name, v)| {
                let own = self.protects(&name).is_none();
                let value = v.map(|v| (own && v.sealed.is_some(), open(v, sealer)));
                (name, value)
            }))
        };
        (mine.group, mine.in_bin) == (theirs.group, theirs.in_bin)
            && fields(mine.entry, &self.sealer) == fields(theirs.entry, &other.sealer)
            && same_files(mine.entry, self, theirs.entry, other)
    }

    pub(crate) fn same_credentials(&self, mine: &Placed, other: &Self, theirs: &Placed) -> bool {
        ["UserName", "Password"].iter().all(|name| {
            let mine = field(mine.entry, name).map(|v| open(v, &self.sealer));
            mine == field(theirs.entry, name).map(|v| open(v, &other.sealer))
        })
    }

    /// The group an entry is in, and whether that is in the recycle bin.
    pub(crate) fn place(&self, id: &Id) -> Option<(Option<Id>, bool)> {
        self.index().get(id).map(|p| (p.group, p.in_bin))
    }

    /// Opens one field.
    pub fn field(&self, entry: &Id, name: &str) -> Option<Zeroizing<String>> {
        field(self.entry(entry)?, name).map(|v| open(v, &self.sealer))
    }

    /// Names of all fields, with whether each is protected.
    pub fn field_names(&self, entry: &Id) -> Vec<(String, bool)> {
        self.entry(entry).map(names).unwrap_or_default()
    }

    pub(crate) fn protects(&self, name: &str) -> Option<bool> {
        let (_, flag, default) = STANDARD.iter().find(|s| s.0 == name)?;
        let set = self
            .root
            .child("Meta")
            .and_then(|m| m.child("MemoryProtection"))
            .and_then(|p| p.text_of(flag));
        Some(set.map_or(*default, |v| v.eq_ignore_ascii_case("true")))
    }

    /// Protects the standard fields as `other` does.
    pub(crate) fn protect_like(
        &mut self,
        other: &Self,
        protected: impl Fn(&str) -> bool,
    ) -> Result<()> {
        let meta = self.meta_mut()?;
        meta.remove_elements(|e| is(e, "MemoryProtection"));
        let mut protection = Element::new("MemoryProtection");
        for (name, flag, _) in STANDARD {
            let on = other.protects(name) == Some(true) || protected(name);
            protection.set_text(flag, if on { "True" } else { "False" });
        }
        meta.push(protection);
        Ok(())
    }

    fn apply(&self, entry: &mut Element, edits: &[FieldEdit]) {
        for edit in edits {
            let standard = self.protects(edit.name);
            let was = field(entry, edit.name).is_some_and(|v| v.sealed.is_some());
            // A standard one is never opened up; the user's own are as asked.
            let protected = standard.map_or(edit.protected, |protect| was || protect);
            let gone =
                |e: &Element| is(e, "String") && e.text_of("Key").as_deref() == Some(edit.name);
            entry.remove_elements(gone);
            let value = match (edit.value, standard) {
                (Some(value), _) => value,
                (None, Some(_)) => "",
                (None, None) => continue,
            };
            let value = if protected {
                Element::protected("Value", self.sealer.seal(value.as_bytes()))
            } else {
                Element::with_text("Value", value)
            };
            let key = Element::with_text("Key", edit.name);
            entry.push(Element::with("String", [key, value]));
        }
    }

    pub(crate) fn add_entry(
        &mut self,
        group: &Id,
        id: &Id,
        edits: &[FieldEdit],
        now: i64,
    ) -> Result<()> {
        let mut entry = Element::new("Entry");
        entry.set_text("UUID", &id_text(id));
        entry.set_text("IconID", "0");
        entry.push(new_times(now));
        let empty = STANDARD.map(|(name, ..)| FieldEdit {
            name,
            value: None,
            protected: false,
        });
        self.apply(&mut entry, &empty);
        self.apply(&mut entry, edits);
        let group = find_mut(self.top_mut()?, "Group", group).ok_or(Error::NotFound)?;
        group.push(entry);
        Ok(())
    }

    /// Whether an entry already is as these edits would make it.
    pub(crate) fn has_edits(&self, id: &Id, edits: &[FieldEdit]) -> bool {
        let Some(entry) = self.entry(id) else {
            return false;
        };
        edits.iter().all(|e| {
            let is = field(entry, e.name);
            let same = |v: &Element, new| *open(v, &self.sealer) == new;
            // For the standard ones, missing, removed and empty are the same,
            // and the file decides which to protect.
            if let Some(protect) = self.protects(e.name) {
                let new = e.value.unwrap_or_default();
                return is.map_or(new.is_empty(), |v| {
                    same(v, new) && (new.is_empty() || v.sealed.is_some() || !protect)
                });
            }
            match (is, e.value) {
                (Some(v), Some(new)) => same(v, new) && v.sealed.is_some() == e.protected,
                (is, new) => is.is_none() && new.is_none(),
            }
        })
    }

    /// Keeps the present version in the history first. Changes nothing if the
    /// fields already have these values.
    pub(crate) fn edit_entry(&mut self, id: &Id, edits: &[FieldEdit], now: i64) -> Result<()> {
        let old = self.entry(id).ok_or(Error::NotFound)?;
        if self.has_edits(id, edits) {
            return Ok(());
        }
        let mut entry = old.clone();
        self.apply(&mut entry, edits);
        self.supersede(id, entry, now)
    }

    fn attached(&self, id: &Id) -> impl Iterator<Item = (String, &Binary)> {
        let entry = self.entry(id).into_iter();
        entry.flat_map(|e| attached(e, self))
    }

    pub fn attachment_names(&self, id: &Id) -> Vec<String> {
        self.attached(id).map(|(name, _)| name).collect()
    }

    pub fn attachment(&self, id: &Id, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        let mut all = self.attached(id);
        let (_, binary) = all.find(|(n, _)| n == name)?;
        Some(binary.data(&self.sealer))
    }

    /// Adds an attachment, or replaces or removes the one of that name. The
    /// present one stays with the history.
    pub(crate) fn attach(
        &mut self,
        id: &Id,
        name: &str,
        data: Option<&[u8]>,
        now: i64,
    ) -> Result<()> {
        let mut entry = self.entry(id).ok_or(Error::NotFound)?.clone();
        entry.remove_elements(|e| is(e, "Binary") && e.text_of("Key").as_deref() == Some(name));
        if let Some(data) = data {
            let mut value = Element::new("Value");
            let number = self.binaries.len().to_string();
            value.attributes.push(("Ref".into(), number));
            let key = Element::with_text("Key", name);
            entry.push(Element::with("Binary", [key, value]));
            let binary = Binary::new(true, data, &self.sealer);
            self.binaries.push(binary);
        }
        self.supersede(id, entry, now)
    }

    /// Earlier versions of an entry, oldest first.
    fn versions(&self, id: &Id) -> impl Iterator<Item = &Element> {
        let history = self.entry(id).and_then(|e| e.child("History"));
        let versions = history.into_iter().flat_map(Element::elements);
        versions.filter(|e| is(e, "Entry"))
    }

    /// When each earlier version was last changed, oldest first.
    pub fn version_times(&self, id: &Id) -> Vec<Option<i64>> {
        self.versions(id).map(modified).collect()
    }

    pub fn version_field(&self, id: &Id, n: usize, name: &str) -> Option<Zeroizing<String>> {
        field(self.versions(id).nth(n)?, name).map(|v| open(v, &self.sealer))
    }

    /// The fields an earlier version has, and whether each is protected.
    pub fn version_names(&self, id: &Id, n: usize) -> Vec<(String, bool)> {
        self.versions(id).nth(n).map(names).unwrap_or_default()
    }

    /// What was changed after version `n`, to reach the next newer one or the
    /// present entry.
    pub fn version_changes(&self, id: &Id, n: usize) -> Option<Changes> {
        let old = self.versions(id).nth(n)?;
        let next = self.versions(id).nth(n.checked_add(1)?);
        let new = match next {
            Some(version) => version,
            None => self.entry(id)?,
        };
        let (was, is) = (first(strings(old)), first(strings(new)));
        fn value<'a>(found: Option<&Option<&'a Element>>) -> Option<&'a Element> {
            found.copied().flatten()
        }
        let text = |v: Option<&Element>| v.map(|v| open(v, &self.sealer)).unwrap_or_default();
        // For the standard ones, missing and empty are the same, and the file
        // decides which to protect.
        let standard = STANDARD
            .iter()
            .filter(|(name, ..)| text(value(was.get(*name))) != text(value(is.get(*name))));
        let mut fields: Vec<String> = standard.map(|(name, ..)| (*name).into()).collect();
        let names: BTreeSet<&String> = was.keys().chain(is.keys()).collect();
        let own = names
            .into_iter()
            .filter(|name| self.protects(name).is_none());
        fields.extend(
            own.filter(|name| {
                let (a, b) = (was.get(*name), is.get(*name));
                let sealed = |v| value(v).map(|v| v.sealed.is_some());
                a.is_some() != b.is_some()
                    || sealed(a) != sealed(b)
                    || text(value(a)) != text(value(b))
            })
            .cloned(),
        );
        Some(Changes {
            fields,
            attachments: !same_files(old, self, new, self),
        })
    }

    /// Brings back an earlier version, attachments included. A grant given to
    /// other credentials is lost.
    pub(crate) fn restore_version(&mut self, id: &Id, n: usize, now: i64) -> Result<()> {
        let mut entry = self.versions(id).nth(n).ok_or(Error::NotFound)?.clone();
        let present = self.entry(id).ok_or(Error::NotFound)?;
        entry.set_text("UUID", &id_text(id));
        // Restoring fields is not a move. Keep the current location metadata,
        // including the absence of a previous parent in a 4.0 file.
        entry.remove_elements(|e| is(e, "PreviousParentGroup"));
        if let Some(parent) = present.child("PreviousParentGroup") {
            entry.push(parent.clone());
        }
        if entry.child("Times").is_none() {
            entry.push(new_times(now));
        }
        if let Some(times) = entry.child_mut("Times") {
            times.remove_elements(|e| is(e, "LocationChanged"));
            if let Some(changed) = present
                .child("Times")
                .and_then(|t| t.child("LocationChanged"))
            {
                times.push(changed.clone());
            }
        }
        entry.remove_elements(|e| is(e, "History"));
        if let Some(history) = present.child("History") {
            entry.push(history.clone());
        }
        let before = self.credentials(id);
        self.supersede(id, entry, now)?;
        if before != self.credentials(id) {
            self.retain_grants(|granted| granted != id)?;
        }
        Ok(())
    }

    /// User name and password.
    pub(crate) fn credentials(&self, id: &Id) -> [Option<Zeroizing<String>>; 2] {
        ["UserName", "Password"].map(|name| self.field(id, name))
    }

    /// How many earlier versions of an entry are kept; `None` for all.
    pub fn history_limit(&self) -> Option<usize> {
        let meta = self.root.child("Meta");
        let set = meta.and_then(|m| m.text_of("HistoryMaxItems")?.parse::<i64>().ok());
        // A negative number means no limit.
        set.map_or(Some(HISTORY_ITEMS), |n| usize::try_from(n).ok())
    }

    /// Puts `entry` in the place of the present one, which goes into its
    /// history.
    fn supersede(&mut self, id: &Id, mut entry: Element, now: i64) -> Result<()> {
        let mut version = self.entry(id).ok_or(Error::NotFound)?.clone();
        version.remove_elements(|e| is(e, "History"));
        stamp(&mut entry, "LastModificationTime", now);

        let keep = self.history_limit().unwrap_or(usize::MAX);
        if entry.child("History").is_none() {
            entry.push(Element::new("History"));
        }
        let mut dropped = Element::new("Dropped");
        if let Some(history) = entry.child_mut("History") {
            history.push(version);
            let count = history.elements().filter(|e| is(e, "Entry")).count();
            let mut extra = count.saturating_sub(keep);
            history.remove_elements(|e| {
                let gone = extra > 0 && is(e, "Entry");
                if gone {
                    extra -= 1;
                    dropped.push(e.clone());
                }
                gone
            });
        }
        *find_mut(self.top_mut()?, "Entry", id).ok_or(Error::NotFound)? = entry;
        self.drop_attachments(&dropped);
        Ok(())
    }

    pub(crate) fn add_group(&mut self, parent: &Id, name: &str, now: i64, id: Id) -> Result<Id> {
        find_mut(self.top_mut()?, "Group", parent)
            .ok_or(Error::NotFound)?
            .push(new_group(&id, name, "48", now));
        Ok(id)
    }

    pub(crate) fn rename_group(&mut self, id: &Id, name: &str, now: i64) -> Result<()> {
        let group = find_mut(self.top_mut()?, "Group", id).ok_or(Error::NotFound)?;
        group.set_text("Name", name);
        stamp(group, "LastModificationTime", now);
        Ok(())
    }

    /// Takes an entry or group out of its parent.
    fn detach(&mut self, id: &Id) -> Result<(Element, Id)> {
        fn take(group: &mut Element, id: &Id) -> Option<(Element, Id)> {
            let mut taken = None;
            group.remove_elements(|e| {
                let hit = taken.is_none()
                    && (is(e, "Entry") || is(e, "Group"))
                    && id_of(e, "UUID") == Some(*id);
                if hit {
                    taken = Some(e.clone());
                }
                hit
            });
            match (taken, id_of(group, "UUID")) {
                (Some(e), Some(parent)) => Some((e, parent)),
                _ => group
                    .elements_mut()
                    .filter(|e| is(e, "Group"))
                    .find_map(|e| take(e, id)),
            }
        }
        take(self.top_mut()?, id).ok_or(Error::NotFound)
    }

    fn drop_dead_grants(&mut self) -> Result<()> {
        let live = self.live_entries();
        self.retain_grants(|id| live.contains(id)).map(drop)
    }

    /// Moves an entry or group. Into the recycle bin its grants are lost.
    pub(crate) fn move_to(&mut self, id: &Id, group: &Id, now: i64) -> Result<()> {
        let version = self.minor_version;
        // Everything is checked before anything is taken out.
        let mut moved = None;
        let mut target = false;
        self.visit(&mut |e, _, _| {
            if id_of(e, "UUID") == Some(*id) {
                moved = Some(e);
            }
            target |= is(e, "Group") && id_of(e, "UUID") == Some(*group);
        });
        let moved = moved.ok_or(Error::NotFound)?;
        if !target || contains_id(moved, group) {
            return Err(Error::NotFound);
        }
        let (mut element, parent) = self.detach(id)?;
        stamp(&mut element, "LocationChanged", now);
        if version >= 1 {
            element.set_text("PreviousParentGroup", &id_text(&parent));
        }
        find_mut(self.top_mut()?, "Group", group)
            .ok_or(Error::NotFound)?
            .push(element);
        self.drop_dead_grants()
    }

    /// Moves to the recycle bin, which is made if there is none.
    pub(crate) fn recycle(&mut self, id: &Id, now: i64, rng: &mut dyn Random) -> Result<()> {
        let top = self.top()?;
        if id_of(top, "UUID") == Some(*id) || !contains_id(top, id) {
            return Err(Error::NotFound);
        }
        let groups = self.groups();
        let bin = self.bin().filter(|b| groups.iter().any(|g| g.id == *b));
        let bin = match bin {
            Some(bin) => bin,
            None => {
                let bin = reserve_id(&mut self.reserved_ids(), rng)?;
                let mut group = new_group(&bin, "Recycle Bin", BIN_ICON, now);
                group.set_text("EnableAutoType", "false");
                group.set_text("EnableSearching", "false");
                self.top_mut()?.push(group);
                let meta = self.meta_mut()?;
                meta.set_text("RecycleBinEnabled", "True");
                meta.set_text("RecycleBinUUID", &id_text(&bin));
                meta.set_text("RecycleBinChanged", &clock::encode(now));
                bin
            }
        };
        self.move_to(id, &bin, now)
    }

    /// Deletes an entry or group for good, with its history, attachments and
    /// grants. Backups still have it.
    pub(crate) fn delete(&mut self, id: &Id, now: i64) -> Result<()> {
        fn ids(e: &Element, out: &mut Vec<Id>) {
            out.extend(id_of(e, "UUID"));
            e.elements()
                .filter(|e| is(e, "Entry") || is(e, "Group"))
                .for_each(|e| ids(e, out));
        }
        let (gone, _) = self.detach(id)?;
        let mut all = Vec::new();
        ids(&gone, &mut all);
        let root = self.root.child_mut("Root").ok_or(Error::BadXml)?;
        if root.child("DeletedObjects").is_none() {
            root.push(Element::new("DeletedObjects"));
        }
        if let Some(deleted) = root.child_mut("DeletedObjects") {
            for id in all {
                let id = Element::with_text("UUID", &id_text(&id));
                let time = Element::with_text("DeletionTime", &clock::encode(now));
                deleted.push(Element::with("DeletedObject", [id, time]));
            }
        }
        self.drop_attachments(&gone);
        self.drop_dead_grants()
    }

    /// Removes the attachments that only `removed` still referred to.
    fn drop_attachments(&mut self, removed: &Element) {
        let (mut candidates, mut used) = (BTreeSet::new(), BTreeSet::new());
        refs(removed, &mut candidates);
        refs(&self.root, &mut used);
        let gone: BTreeSet<usize> = candidates.difference(&used).copied().collect();
        if gone.is_empty() {
            return;
        }
        let kept = (0..self.binaries.len()).filter(|n| !gone.contains(n));
        let to: BTreeMap<usize, usize> = kept.enumerate().map(|(new, old)| (old, new)).collect();
        let mut n = 0;
        self.binaries.retain(|_| {
            n += 1;
            to.contains_key(&(n - 1))
        });
        self.shift_inner_fields(&gone);
        renumber(&mut self.root, &to);
    }

    /// Copies the groups and entries of `other`, except its recycle bin, into
    /// a new group.
    pub(crate) fn copy_from(
        &mut self,
        other: &Self,
        name: &str,
        now: i64,
        rng: &mut dyn Random,
    ) -> Result<Id> {
        let bin = other.bin();
        let mut top = other.top()?.clone();
        remove_group(&mut top, bin);
        top.set_text("Name", name);

        let mut used = self.reserved_ids();
        let mut incoming = BTreeSet::new();
        walk(&top, None, None, false, &mut |e, _, _| {
            incoming.extend(id_of(e, "UUID"))
        });
        let conflicts: Vec<_> = incoming.intersection(&used).copied().collect();
        used.extend(other.reserved_ids());
        let mut renamed = BTreeMap::new();
        for old in conflicts {
            renamed.insert(old, reserve_id(&mut used, rng)?);
        }
        follow_ids(&mut top, &incoming, &renamed, None);
        reseal(&mut top, &other.sealer, &self.sealer);

        let mut wanted = BTreeSet::new();
        refs(&top, &mut wanted);
        let mut to = BTreeMap::new();
        for old in wanted {
            let binary = other
                .binaries
                .get(old)
                .ok_or(Error::Damaged("attachment"))?;
            to.insert(old, self.binaries.len());
            let data = binary.data(&other.sealer);
            let copy = Binary::new(binary.protected, &data, &self.sealer);
            self.binaries.push(copy);
        }
        renumber(&mut top, &to);
        self.copy_icons(other)?;

        self.minor_version = self.minor_version.max(other.minor_version);
        stamp(&mut top, "LocationChanged", now);
        let id = id_of(&top, "UUID").ok_or(Error::SelfCheck)?;
        self.top_mut()?.push(top);
        Ok(id)
    }

    fn copy_icons(&mut self, other: &Self) -> Result<()> {
        fn icons(db: &Database) -> impl Iterator<Item = &Element> {
            let icons = db.root.child("Meta").and_then(|m| m.child("CustomIcons"));
            icons.into_iter().flat_map(Element::elements)
        }
        let have: BTreeSet<Id> = icons(self).filter_map(|e| id_of(e, "UUID")).collect();
        let is_new = |e: &&Element| id_of(e, "UUID").is_some_and(|id| !have.contains(&id));
        let mut new: Vec<Element> = icons(other).filter(is_new).cloned().collect();
        for icon in &mut new {
            reseal(icon, &other.sealer, &self.sealer);
        }
        let meta = self.meta_mut()?;
        if !new.is_empty() && meta.child("CustomIcons").is_none() {
            meta.push(Element::new("CustomIcons"));
        }
        if let Some(icons) = meta.child_mut("CustomIcons") {
            new.into_iter().for_each(|icon| icons.push(icon));
        }
        Ok(())
    }
}

fn remove_group(group: &mut Element, id: Option<Id>) {
    if id.is_some() {
        group.remove_elements(|e| is(e, "Group") && id_of(e, "UUID") == id);
        let groups = group.elements_mut().filter(|e| is(e, "Group"));
        groups.for_each(|e| remove_group(e, id));
    }
}

/// Applies the new ids, in the history and in references as well.
fn follow_ids(
    e: &mut Element,
    incoming: &BTreeSet<Id>,
    renamed: &BTreeMap<Id, Id>,
    owner: Option<Id>,
) {
    if let Some(id) = owner.or_else(|| id_of(e, "UUID").and_then(|old| renamed.get(&old).copied()))
    {
        e.set_text("UUID", &id_text(&id));
    }
    for name in ["PreviousParentGroup", "LastTopVisibleEntry"] {
        if let Some(old) = id_of(e, name) {
            if let Some(new) = renamed.get(&old) {
                e.set_text(name, &id_text(new));
            } else if !incoming.contains(&old) {
                // In particular, the recycle bin did not come along.
                e.set_text(name, &id_text(&NIL));
            }
        }
    }
    let owner = id_of(e, "UUID");
    for child in e.elements_mut() {
        if is(child, "History") {
            for version in child.elements_mut().filter(|c| is(c, "Entry")) {
                follow_ids(version, incoming, renamed, owner);
            }
        } else if is(child, "Entry") || is(child, "Group") {
            follow_ids(child, incoming, renamed, None);
        }
    }
}

/// For what goes into another database.
pub(crate) fn reseal(e: &mut Element, from: &Sealer, to: &Sealer) {
    if let Some(sealed) = &mut e.sealed {
        *sealed = to.seal(&from.open(sealed));
    }
    e.elements_mut().for_each(|c| reseal(c, from, to));
}
