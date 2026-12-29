//! The list that floats over the window: every command, and the groups.

use fast_ui::input::Event;
use fast_ui::paint::{Painter, Rect};
use fast_ui::widgets::{CommandAction, CommandList, Items, Row, place_center};
use vault_core::meta::Id;
use vault_core::vault::Vault;

use crate::app::{Act, App, ImportPage, Page, Slot};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pick {
    Act(Act),
    Go(Target),
    /// Lists only this group.
    Show(Option<Id>),
    /// Puts the entry being edited there.
    Into(Id),
    NewGroup(String, bool),
    GroupPage(Id),
    /// The column of a file being imported that this field comes from.
    Column(usize, Option<usize>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Code,
    Settings,
    Drafts,
}

impl Target {
    pub fn page(self) -> Page {
        match self {
            Self::Code => Page::Code(None),
            Self::Settings => Page::Settings,
            Self::Drafts => Page::Drafts,
        }
    }
}

struct Item {
    label: String,
    keys: &'static str,
    pick: Pick,
}

struct Fitting(Vec<(u64, Item)>);

impl Items for Fitting {
    fn count(&self) -> usize {
        self.0.len()
    }

    fn id(&self, index: usize) -> u64 {
        self.0.get(index).map_or(0, |i| i.0)
    }

    fn row(&self, index: usize) -> Row {
        match self.0.get(index) {
            Some((_, item)) => Row::new(item.label.clone()).trailing(item.keys).sensitive(),
            None => Row::default(),
        }
    }
}

pub struct Menu {
    pub hint: &'static str,
    panel: CommandList,
    all: Vec<Item>,
    fitting: Fitting,
    /// Whether what was typed can become a new group, for the editor or not.
    makes_group: Option<bool>,
}

impl Menu {
    pub fn commands(app: &App) -> Self {
        let mut all = Vec::new();
        let mut add = |label: &str, keys: &'static str, pick: Pick| {
            all.push(Item {
                label: label.into(),
                keys,
                pick,
            });
        };
        add("新增項目", "Ctrl+N", Pick::Act(Act::NewEntry));
        let entries = app.vault().map(Vault::entries).unwrap_or_default();
        let selected = entries.iter().find(|e| Some(e.id) == app.selected());
        let there = selected.is_some_and(|e| !e.in_bin);
        if there {
            add("編輯項目", "Ctrl+E", Pick::Act(Act::Edit));
        }
        if selected.is_some() {
            add(
                "複製密碼",
                "Ctrl+C",
                Pick::Act(Act::CopyField(crate::app::Field::Secret)),
            );
            add(
                "複製帳號",
                "Ctrl+B",
                Pick::Act(Act::CopyField(crate::app::Field::User)),
            );
            add("開啟網址", "Ctrl+U", Pick::Act(Act::OpenUrl));
        }
        if there {
            add("看修改歷程", "", Pick::Act(Act::History));
        }
        add("匯入", "", Pick::Act(Act::ImportFile));
        add("從備份還原", "", Pick::Act(Act::Copies));
        add("建立新的復原碼", "", Pick::Go(Target::Code));
        add("更換主密碼", "", Pick::Act(Act::NewPassword));
        let groups = app.vault().map(Vault::groups).unwrap_or_default();
        let group = groups.iter().find(|g| Some(g.id) == app.group);
        if let Some(group) = group.filter(|g| !g.in_bin).map(|g| g.id) {
            add("群組改名或移除", "", Pick::GroupPage(group));
        }
        let session = app.session.as_ref();
        if session.is_some_and(|s| s.drafts().next().is_some()) || !app.others.is_empty() {
            add("沒完成的編輯", "", Pick::Go(Target::Drafts));
        }
        add("設定", "", Pick::Go(Target::Settings));
        add("鎖定", "Ctrl+L", Pick::Act(Act::Lock));
        Self::new(all, "輸入要做的事", None)
    }

    /// All groups, to list one or, with `into`, to put an entry in one.
    pub fn groups(app: &App, into: bool) -> Self {
        let groups = app.vault().map(Vault::groups).unwrap_or_default();
        let mut all = Vec::new();
        if !into {
            all.push(Item {
                label: "所有項目".into(),
                keys: "",
                pick: Pick::Show(None),
            });
        }
        for g in &groups {
            // The bin only as a whole, and the top group only to put into.
            let below_bin = g.in_bin && groups.iter().any(|p| Some(p.id) == g.parent && p.in_bin);
            if below_bin || into && g.in_bin || !into && g.parent.is_none() {
                continue;
            }
            let label = match (g.in_bin, g.parent.is_none()) {
                (true, _) => "資源回收筒".into(),
                (_, true) => "（最上層）".into(),
                _ => path(&groups, g),
            };
            all.push(Item {
                label,
                keys: "",
                pick: if into {
                    Pick::Into(g.id)
                } else {
                    Pick::Show(Some(g.id))
                },
            });
        }
        Self::new(all, "找群組，或輸入新群組的名稱", Some(into))
    }

    /// Where a field of what is imported comes from.
    pub fn columns(page: &ImportPage, field: usize) -> Option<Self> {
        let import = page.parsed.as_ref().ok()?;
        let item = |label: String, column| Item {
            label,
            keys: "",
            pick: Pick::Column(field, column),
        };
        let mut all = vec![item("（沒有）".into(), None)];
        for at in 0..import.columns {
            all.push(item(ImportPage::column(import, at), Some(at)));
        }
        Some(Self::new(all, "選擇欄位", None))
    }

    fn new(all: Vec<Item>, hint: &'static str, makes_group: Option<bool>) -> Self {
        let mut menu = Self {
            hint,
            panel: CommandList::with_input("沒有符合的", hint),
            all,
            fitting: Fitting(Vec::new()),
            makes_group,
        };
        // fast-ui requires this on every opening, even though our panel is fresh.
        // Changing the filter must keep the first click, so do not put it in filter.
        menu.panel.appear();
        menu.filter("");
        menu
    }

    pub fn filter(&mut self, text: &str) {
        let wanted = text.trim().to_lowercase();
        let fits = |i: &Item| {
            wanted
                .split_whitespace()
                .all(|w| i.label.to_lowercase().contains(w))
        };
        let mut found: Vec<(u64, Item)> = Vec::new();
        for (n, item) in self.all.iter().enumerate().filter(|(_, i)| fits(i)) {
            let item = Item {
                label: item.label.clone(),
                keys: item.keys,
                pick: item.pick.clone(),
            };
            found.push((n as u64 + 1, item));
        }
        if let Some(into) = self.makes_group
            && !wanted.is_empty()
            && !self.all.iter().any(|i| i.label.to_lowercase() == wanted)
        {
            let name = text.trim().to_owned();
            let item = Item {
                label: format!("建立群組「{name}」"),
                keys: "",
                pick: Pick::NewGroup(name, into),
            };
            found.push((0, item));
        }
        self.fitting = Fitting(found);
        self.panel.reset();
        self.panel.update(&self.fitting);
    }

    pub fn place(&mut self, bounds: Rect) {
        let height = self.panel.height(self.fitting.0.len(), 12);
        self.panel.set_rect(place_center(bounds, 460.0, height));
        self.panel.update(&self.fitting);
    }

    pub fn edit_rect(&self) -> Option<Rect> {
        self.panel.edit_rect()
    }

    /// `Some(None)` closes it without a choice.
    pub fn event(&mut self, event: &Event) -> Option<Option<Pick>> {
        if let Event::Down(x, y) = *event
            && !self.panel.rect().contains(x, y)
        {
            return Some(None);
        }
        match self.panel.event(event, &self.fitting)? {
            CommandAction::Picked(at, _) => {
                Some(self.fitting.0.get(at).map(|(_, i)| i.pick.clone()))
            }
            CommandAction::Dismissed => Some(None),
            _ => None,
        }
    }

    pub fn paint(&mut self, p: &mut Painter) {
        if let Some(input) = &mut self.panel.input {
            // The edit control is always there and shows the text.
            input.focused = true;
        }
        self.panel.paint(p, &self.fitting);
    }

    /// The box its text belongs to.
    pub const SLOT: Slot = Slot::Menu;
}

fn path(groups: &[vault_core::tree::GroupInfo], g: &vault_core::tree::GroupInfo) -> String {
    let mut names = vec![g.name.clone()];
    let mut at = g.parent;
    while let Some(parent) = at.and_then(|id| groups.iter().find(|p| p.id == id)) {
        if parent.parent.is_none() || names.len() > 20 {
            break;
        }
        names.push(parent.name.clone());
        at = parent.parent;
    }
    names.reverse();
    names.join(" / ")
}
