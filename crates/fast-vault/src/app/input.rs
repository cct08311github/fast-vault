//! Mouse, keyboard and typing.

use super::*;

/// What is below a message or the menu is given this in place of an event.
pub(crate) fn instead(event: &Event) -> Event {
    match event {
        Event::Up(..) | Event::CaptureLost => Event::CaptureLost,
        _ => Event::Leave,
    }
}

impl App {
    /// The user did something in this window.
    pub fn used(&mut self) {
        self.watch.used(self.now.ms);
    }

    pub fn mouse(&mut self, event: &Event) {
        if let Event::Move(x, y) | Event::Down(x, y) | Event::DoubleClick(x, y) | Event::Up(x, y) =
            *event
        {
            self.pointer = (x, y);
        }
        if !matches!(event, Event::Move(..) | Event::Leave) {
            self.used();
        }
        if self.toast.event(event, Instant::now()) {
            return;
        }
        // What happens over a message is for nothing below it.
        if self.over_toast() {
            let below = instead(event);
            match &mut self.menu {
                Some(menu) => {
                    menu.event(&below);
                }
                None => self.pass_by(&below),
            }
            return;
        }
        if let Some(mut menu) = self.menu.take() {
            // Nor is what happens to the menu.
            self.pass_by(&instead(event));
            match menu.event(event) {
                Some(Some(pick)) => self.pick(pick),
                Some(None) => self.refresh(),
                None => self.menu = Some(menu),
            }
            return;
        }
        if matches!(self.screen, Screen::Main) && self.side(event) {
            return;
        }
        if matches!(event, Event::Down(..) | Event::DoubleClick(..)) {
            self.at = At::Form;
            self.searching = false;
            self.list.focus = Focus::None;
        }
        let hit = self.form.event(event, &mut self.inputs);
        if let Some(Hit::Act(act)) = hit {
            self.act(act);
        }
    }

    /// Whether the pointer is on the message at the bottom.
    pub fn over_toast(&self) -> bool {
        let (x, y) = self.pointer;
        self.toast.is_open() && self.toast.rect().contains(x, y)
    }

    /// Lets the list and the page know that an event is not theirs.
    fn pass_by(&mut self, instead: &Event) {
        self.list.event(instead, &self.lines);
        self.form.event(instead, &mut self.inputs);
    }

    /// The search and the list. True if the event was only for them.
    pub(super) fn side(&mut self, event: &Event) -> bool {
        let (x, y) = self.pointer;
        if matches!(event, Event::Wheel(_)) {
            let on = self.list.rect().contains(x, y);
            if on {
                self.list.event(event, &self.lines);
            }
            return on;
        }
        let over = match *event {
            Event::Down(x, y) | Event::DoubleClick(x, y) => self.over_side(x, y),
            _ => false,
        };
        if over && !self.leave_page() {
            return true;
        }
        if let Event::Down(x, y) | Event::DoubleClick(x, y) = *event
            && self.inputs.get(&Slot::Search).is_some_and(|i| i.over(x, y))
        {
            self.search();
            return true;
        }
        if over {
            self.at = At::List;
            self.searching = false;
            self.list.focus = Focus::Pointer;
            self.form.blur();
        }
        let before = self.list.selected_id();
        self.list.event(event, &self.lines);
        if over || self.list.selected_id() != before {
            self.show_selected();
        }
        over
    }

    pub(super) fn over_side(&self, x: f32, y: f32) -> bool {
        self.list.rect().contains(x, y)
            || self.inputs.get(&Slot::Search).is_some_and(|i| i.over(x, y))
    }

    pub(super) fn show_selected(&mut self) {
        if matches!(self.page, Page::Entry) {
            self.refresh();
        } else {
            let at = self.at;
            self.go(Page::Entry);
            self.at = at;
        }
    }

    /// Whether the page may be left for another entry. What is typed is not
    /// thrown away by a click beside it.
    pub(super) fn leave_page(&mut self) -> bool {
        let stay = self.must_stay();
        if stay {
            self.say("請先完成或取消目前的頁面");
        }
        !stay
    }

    fn must_stay(&self) -> bool {
        self.busy.is_some()
            || match &self.page {
                Page::Edit(editor) => self.changed(editor),
                Page::Group(id) => self.vault().is_some_and(|v| {
                    v.groups()
                        .iter()
                        .any(|g| g.id == *id && g.name.as_str() != self.typed(Slot::GroupName))
                }),
                Page::Password { forced } => *forced,
                Page::Code(code) => code.is_some(),
                _ => false,
            }
    }

    pub fn search(&mut self) {
        if self.leave_page() {
            self.form.blur();
            self.at = At::List;
            self.list.focus = Focus::None;
            self.searching = true;
        }
    }

    pub fn key(&mut self, key: K, shift: bool) {
        self.used();
        let event = Event::Key(key);
        if let Some(mut menu) = self.menu.take() {
            match menu.event(&event) {
                Some(Some(pick)) => self.pick(pick),
                Some(None) => self.refresh(),
                None => self.menu = Some(menu),
            }
            return;
        }
        match key {
            K::Tab => return self.tab(shift),
            K::Escape => {
                let main = matches!(self.screen, Screen::Main);
                if self.searching && !self.typed(Slot::Search).is_empty() {
                    if let Some(input) = self.inputs.get_mut(&Slot::Search) {
                        input.text.clear();
                    }
                    self.relist();
                    self.refresh();
                } else if main && self.at == At::Form && self.leave_page() {
                    self.back();
                }
                return;
            }
            _ => {}
        }
        if self.at == At::List {
            if !matches!(self.page, Page::Entry) && !self.leave_page() {
                return;
            }
            if key == K::Enter {
                // The list refuses one that has not been drawn yet.
                let open = self.list.event(&event, &self.lines);
                if matches!(open, Some(ListAction::Activated(..))) {
                    self.act(Act::Edit);
                }
                return;
            }
            let before = self.list.selected_id();
            self.list.event(&event, &self.lines);
            if self.list.selected_id() != before {
                self.show_selected();
            }
            return;
        }
        if key == K::Enter && self.form.focused_input().is_some() {
            return self.submit();
        }
        if let Some(Hit::Act(act)) = self.form.event(&event, &mut self.inputs) {
            self.act(act);
        }
    }

    /// Enter in an input box does what the main button of the page does.
    pub(super) fn submit(&mut self) {
        let act = match (&self.screen, &self.page) {
            (Screen::New, _) => Act::Create,
            (Screen::Gate { .. }, _) => Act::Unlock,
            (Screen::Main, Page::Edit(_)) => match self.form.focused_input() {
                // Hidden, the safer of the two.
                Some(Slot::CustomName) => Act::AddSecret,
                // A new line.
                Some(slot)
                    if self
                        .inputs
                        .get(&slot)
                        .is_some_and(|i| i.kind == Kind::Lines) =>
                {
                    return;
                }
                _ => Act::Save,
            },
            (Screen::Main, Page::Password { .. }) => Act::NewPassword,
            (Screen::Main, Page::Code(None)) => Act::NewCode,
            (Screen::Main, Page::Code(Some(_))) => Act::ConfirmCode,
            (Screen::Main, Page::Group(_)) => Act::RenameGroup,
            (Screen::Main, Page::Other { .. }) => Act::OpenOther,
            _ => return,
        };
        self.act(act);
    }

    /// Search, list, page and round again.
    pub(super) fn tab(&mut self, back: bool) {
        if !matches!(self.screen, Screen::Main) {
            if !self.form.tab(back) {
                self.form.enter(back);
            }
            return;
        }
        if self.at == At::Form && self.must_stay() {
            if !self.form.tab(back) {
                self.form.enter(back);
            }
            return;
        }
        match (self.at, self.searching, back) {
            (At::List, true, false) | (At::Form, _, true)
                if self.at == At::List || !self.form.tab(true) =>
            {
                (self.at, self.searching) = (At::List, false);
                self.list.focus = Focus::Keyboard;
                self.form.blur();
            }
            (At::List, false, true) => {
                self.list.focus = Focus::None;
                self.searching = true;
            }
            (At::List, _, _) => {
                self.list.focus = Focus::None;
                self.searching = false;
                self.at = At::Form;
                if !self.form.enter(back) {
                    self.at = At::List;
                    self.searching = true;
                }
            }
            (At::Form, _, false) if !self.form.tab(false) => {
                self.at = At::List;
                self.searching = true;
            }
            _ => {}
        }
    }

    /// Ctrl with a letter. True if it means something here.
    pub fn chord(&mut self, letter: char, shift: bool) -> bool {
        self.chord_key(letter, shift, false)
    }

    /// A held shortcut must not fire again. Unhandled letters, including
    /// native paste and undo in an ordinary edit box, still go to Windows.
    pub fn chord_key(&mut self, letter: char, shift: bool, again: bool) -> bool {
        self.used();
        if letter == 'L' {
            if !again {
                self.lock();
            }
            return true;
        }
        let main = matches!(self.screen, Screen::Main);
        if !main || self.busy.is_some() || self.menu.is_some() {
            return false;
        }
        let typing = self.editing().is_some() || self.form.focused_input().is_some();
        let act = match (letter, shift) {
            ('P', true) => Act::Menu,
            ('F', false) => {
                if !again {
                    self.search();
                }
                return true;
            }
            ('S', false) if matches!(self.page, Page::Edit(_)) => Act::Save,
            ('S', false) if matches!(self.page, Page::Group(_)) => Act::RenameGroup,
            ('N', false) => Act::NewEntry,
            ('E', false) => Act::Edit,
            ('B', false) => Act::CopyField(Field::User),
            ('U', false) => Act::OpenUrl,
            ('C', false) if !typing || self.searching => Act::CopyField(Field::Secret),
            _ => return false,
        };
        if again {
            return true;
        }
        let leaves = matches!(act, Act::NewEntry | Act::Edit | Act::Menu);
        if !leaves || self.leave_page() {
            self.act(act);
        }
        true
    }

    // ----- Typing -----

    /// The box the system's edit control belongs in, if any.
    pub fn editing(&self) -> Option<Slot> {
        if self.menu.is_some() {
            return Some(Slot::Menu);
        }
        if self.busy.is_some() {
            return None;
        }
        if self.at == At::List && matches!(self.screen, Screen::Main) {
            return self.searching.then_some(Slot::Search);
        }
        let slot = self.form.focused_input()?;
        let input = self.inputs.get(&slot)?;
        (input.kind != Kind::Secret).then_some(slot)
    }

    /// The box whose letters come to us one by one.
    pub fn secret_slot(&self) -> Option<Slot> {
        if self.menu.is_some()
            || self.busy.is_some()
            || self.at == At::List && matches!(self.screen, Screen::Main)
        {
            return None;
        }
        let slot = self.form.focused_input()?;
        (self.inputs.get(&slot)?.kind == Kind::Secret).then_some(slot)
    }

    /// Letters for a secret box. Backspace and Ctrl+Backspace come as such.
    pub fn letter(&mut self, c: char) {
        self.used();
        if c.is_control() && !matches!(c, '\u{8}' | '\u{7f}') {
            return;
        }
        self.retyped();
        let Some(input) = self.secret_slot().and_then(|s| self.inputs.get_mut(&s)) else {
            return;
        };
        input.error = None;
        match c {
            '\u{8}' => input.text.pop(),
            '\u{7f}' => input.text.clear(),
            c => {
                input.text.push(c.encode_utf8(&mut [0; 4]));
            }
        }
        self.refresh();
    }

    pub fn paste(&mut self, text: &str) {
        self.used();
        if let Some(input) = self.secret_slot().and_then(|s| self.inputs.get_mut(&s)) {
            // One line, as copied from a page or a table. What cannot be typed
            // would not be seen here, and nobody could type it again.
            let text = text.trim_matches(['\r', '\n', '\t']);
            let parts = || text.split(char::is_control);
            let long: usize = parts().map(str::len).sum();
            if input.text.len() + long > input.text.limit() {
                self.say("貼上的內容太長，沒有貼上");
                return self.refresh();
            }
            for part in parts() {
                input.text.push(part);
            }
            if long > 0 {
                input.error = None;
                self.retyped();
            }
            let cut = parts().count() > 1;
            // It may belong to a password that is in use somewhere.
            let kept = parts().any(vault_core::master_password::has_unseen);
            match (cut, kept) {
                (true, false) => self.say("貼上的內容有換行或控制字元，已經去掉"),
                (false, true) => self
                    .say("貼上的內容夾帶看不見的字元，已照原樣貼上。若不是刻意的，請改用鍵盤輸入"),
                (true, true) => self
                    .say("貼上的內容有換行，已經去掉；另有看不見的字元，照原樣貼上。若不是刻意的，請改用鍵盤輸入"),
                (false, false) => {}
            }
            self.refresh();
        }
    }

    /// What was asked about a box does not hold for other text in it.
    fn retyped(&mut self) {
        let slot = self.secret_slot();
        if slot == Some(Slot::New) {
            self.made = false;
        }
        if let Some(Question { ask, .. }) = self.question
            && match ask {
                Ask::Modest => slot == Some(Slot::New),
                Ask::CopyTyped(of) => slot == Some(of),
                _ => false,
            }
        {
            self.question = None;
        }
    }

    /// The edit control has this text now.
    pub fn edited(&mut self, text: &str) {
        self.used();
        match self.editing() {
            Some(Slot::Menu) => {
                if let Some(menu) = &mut self.menu {
                    menu.filter(text);
                }
            }
            Some(slot) => {
                if let Some(input) = self.inputs.get_mut(&slot) {
                    input.text.set(text);
                    input.error = None;
                }
                if slot == Slot::Search {
                    self.relist();
                }
                self.refresh();
            }
            None => {}
        }
    }

    pub(super) fn pick(&mut self, pick: Pick) {
        self.menu = None;
        match pick {
            Pick::Act(act) => self.act(act),
            Pick::Go(page) => {
                if self.leave_page() {
                    self.go(page.page());
                }
            }
            Pick::Show(group) => {
                if self.leave_page() {
                    self.group = group;
                    self.relist();
                    self.show_selected();
                }
            }
            Pick::Into(group) => {
                if let Page::Edit(editor) = &mut self.page {
                    editor.group = group;
                }
                self.refresh();
            }
            Pick::Column(field, column) => {
                if let Page::Import(page) = &self.page
                    && let Ok(import) = &page.parsed
                {
                    let mut mapping = import.mapping.clone();
                    for (n, to) in mapping.fields().into_iter().enumerate() {
                        if n == field {
                            *to = column;
                        } else if column.is_some() && *to == column {
                            // One column is one thing.
                            *to = None;
                        }
                    }
                    let columns = Columns::Manual {
                        mapping,
                        has_header: page.has_header(),
                    };
                    self.import_again(page.encoding, columns);
                }
            }
            Pick::NewGroup(name, into) => self.new_group(&name, into),
            Pick::GroupPage(id) => {
                if self.leave_page() {
                    self.go(Page::Group(id));
                }
            }
        }
    }

    /// A group of its own is saved at once; the edit goes on in it.
    pub(super) fn new_group(&mut self, name: &str, into: bool) {
        let Some(mut vault) = self.vault().cloned() else {
            return;
        };
        let top = vault.groups().first().map(|g| g.id);
        let made = top.ok_or(VaultError::NotFound);
        match made.and_then(|top| vault.add_group(&top, name, self.now.secs, &mut self.rng)) {
            Ok(id) => self.save(vault, Then::Group { id, into }),
            Err(e) => self.problem = Some(words::error(&Error::Vault(e))),
        }
        self.refresh();
    }

    /// A button of the left side.
    pub fn from_side(&mut self, act: Act) {
        self.used();
        if act == Act::Lock || self.leave_page() {
            self.act(act);
        }
    }
}
