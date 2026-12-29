//! The editor of an entry.

use super::*;

/// The box of a field of the user's own, with its value in it. The one-line
/// control may cut or change a text with line breaks.
pub(super) fn custom_box(name: &str, protected: bool, value: &str) -> Input {
    let kind = if protected {
        Kind::Secret
    } else if value.contains(['\r', '\n']) {
        Kind::Lines
    } else {
        Kind::Line
    };
    Input::new(kind, name, "").with(value)
}

impl App {
    pub(super) fn edit(&mut self, mut editor: Editor, fields: Vec<DraftField>) {
        self.drop_inputs();
        let line = |label: &str, hint: &str| Input::new(Kind::Line, label, hint);
        self.put(Slot::Title, line("名稱", "例如：檔案伺服器"));
        self.put(Slot::User, line("帳號", ""));
        self.put(Slot::Secret, Input::new(Kind::Secret, "密碼", ""));
        self.put(Slot::Url, line("網址", "https://"));
        self.put(Slot::Notes, Input::new(Kind::Lines, "備註", ""));
        self.put(Slot::CustomName, line("新增自訂欄位", "欄位名稱"));
        for (n, (name, protected)) in editor.custom.iter().enumerate() {
            let value = fields.iter().find(|f| f.name == *name);
            let value = value.map_or("", |f| &f.value);
            self.put(Slot::Custom(n), custom_box(name, *protected, value));
        }
        for (name, slot) in STANDARD {
            let field = fields.iter().find(|f| f.name == name);
            if let (Some(field), Some(input)) = (field, self.inputs.get_mut(&slot)) {
                input.text.set(&field.value);
                if field.protected {
                    editor.protected.push(slot);
                }
            }
        }
        self.page = Page::Edit(editor);
        self.problem = None;
        self.open();
    }

    pub(super) fn edit_entry(&mut self, id: Id) {
        let Some(vault) = self.vault() else { return };
        let Some(group) = vault.entries().into_iter().find(|e| e.id == id) else {
            return;
        };
        let names = vault.field_names(&id);
        let fields = names
            .iter()
            .filter_map(|(name, protected)| {
                Some(DraftField {
                    name: name.clone(),
                    value: vault.field(&id, name)?,
                    protected: *protected,
                })
            })
            .collect();
        let editor = Editor {
            entry: id,
            is_new: false,
            group: group.group,
            custom: custom(names),
            protected: Vec::new(),
            draft: None,
        };
        self.edit(editor, fields);
    }

    pub(super) fn new_entry(&mut self) {
        let Some(vault) = self.vault() else { return };
        let groups = vault.groups();
        let usable = |id: &Id| groups.iter().any(|g| g.id == *id && !g.in_bin);
        let group = self.group.filter(usable);
        let Some(group) = group.or(groups.first().map(|g| g.id)) else {
            return;
        };
        let Ok(entry) = Vault::new_id(&mut self.rng) else {
            return;
        };
        let editor = Editor {
            entry,
            is_new: true,
            group,
            custom: Vec::new(),
            protected: Vec::new(),
            draft: None,
        };
        self.edit(editor, Vec::new());
    }

    pub(super) fn draft(&self, editor: &Editor) -> Draft {
        let field = |name: &str, slot: Slot, protected: bool| DraftField {
            name: name.into(),
            value: self.secret(slot),
            protected,
        };
        let standard = STANDARD.iter().map(|(name, slot)| {
            field(
                name,
                *slot,
                *slot == Slot::Secret || editor.protected.contains(slot),
            )
        });
        let custom = editor.custom.iter().enumerate();
        let custom = custom.map(|(n, (name, p))| field(name, Slot::Custom(n), *p));
        Draft {
            entry: editor.entry,
            group: editor.group,
            fields: standard.chain(custom).collect(),
        }
    }

    /// Whether the editor holds anything the vault does not.
    pub fn changed(&self, editor: &Editor) -> bool {
        let Some(vault) = self.vault() else {
            return false;
        };
        if editor.is_new {
            return editor.draft.is_some()
                || self
                    .draft(editor)
                    .fields
                    .iter()
                    .any(|f| !f.value.is_empty());
        }
        !vault.has_draft(&self.draft(editor))
    }

    pub(super) fn save_edit(&mut self) {
        let Page::Edit(editor) = &self.page else {
            return;
        };
        if self.typed(Slot::Title).trim().is_empty() {
            return self.fault(Slot::Title, "請輸入名稱");
        }
        if !self.changed(editor) {
            return self.then(Then::Close, true);
        }
        let draft = self.draft(editor);
        let Some(mut vault) = self.vault().cloned() else {
            return;
        };
        let now = self.now.secs;
        match vault.apply_draft(&draft, now) {
            Ok(()) => self.save(vault, Then::Close),
            Err(VaultError::Placeholder) => self.fault(
                Slot::Secret,
                "密碼裡有 {TITLE} 這類寫法，其他密碼軟體會把它換成別的內容，請改掉。",
            ),
            Err(e) => {
                self.problem = Some(words::error(&Error::Vault(e)));
                self.refresh();
            }
        }
    }

    pub(super) fn suggest(&mut self, symbols: bool) {
        match crate::suggest::password(20, symbols, &mut self.rng) {
            Ok(password) => {
                if let Some(input) = self.inputs.get_mut(&Slot::Secret) {
                    input.text.set(&password);
                }
            }
            Err(e) => self.problem = Some(words::error(&Error::Vault(e))),
        }
    }
}
