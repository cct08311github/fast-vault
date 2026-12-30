//! The window without a window: jobs run at once, on a disk in memory.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::path::PathBuf;

use fast_ui::input::{Event, Key};
use fast_ui::paint::{Font, Measure, Painter, Rect, Shape};
use fast_ui::theme::{LIGHT, Theme};
use fast_vault::app::{Act, App, Now, Page, Screen, Slot, Want};
use fast_vault::lanes::{Done, DraftLane, FileLane, Job, outside, second};
use fast_vault::settings::Settings;
use fast_vault::view::View;
use vault_store::Store;
use vault_store::fake::FakeDisk;
use vault_store::names::Layout;

pub const ONE: &str = "tulip7 Kanban glacier ox";
pub const TWO: &str = "velvet9 Orbit pickle dune";
pub const START: i64 = 1_798_117_227;
const MEMORY: u64 = 8 << 30;
pub const SIZE: (f32, f32) = (1080.0, 720.0);

/// Chinese characters as wide as the size, others about half. Fails a test
/// that hands a secret to the measuring that remembers.
pub struct Fake;

pub const SECRET: &str = "h4sh-Kestrel";

impl Measure for Fake {
    fn measure(&self, text: &str, font: Font, wrap: Option<f32>) -> (f32, f32) {
        assert!(
            !text.contains(SECRET),
            "a secret was measured to be remembered"
        );
        self.measure_sensitive(text, font, wrap)
    }

    fn measure_sensitive(&self, text: &str, font: Font, wrap: Option<f32>) -> (f32, f32) {
        let wide = |c: char| font.size() * if c.is_ascii() { 0.55 } else { 1.0 };
        let mut lines = 0.0;
        let mut most: f32 = 0.0;
        for line in text.split('\n') {
            let w: f32 = line.chars().map(wide).sum();
            most = most.max(w);
            lines += wrap.map_or(1.0, |room| (w / room.max(1.0)).ceil().max(1.0));
        }
        (
            wrap.map_or(most, |room| most.min(room)),
            lines * font.line(),
        )
    }
}

pub struct Stage<'a> {
    pub app: App,
    pub view: View,
    pub now: Now,
    files: FileLane<'a>,
    drafts: DraftLane<'a>,
    disk: &'a FakeDisk,
    pub answers: VecDeque<(u32, Done)>,
    pub wants: Vec<Want>,
}

pub fn layout() -> Layout {
    Layout {
        root: PathBuf::from("/r"),
        second: None,
    }
}

impl<'a> Stage<'a> {
    pub fn new(disk: &'a FakeDisk) -> Self {
        Self::with_settings(disk, Settings::default())
    }

    pub fn with_settings(disk: &'a FakeDisk, settings: Settings) -> Self {
        let mut paths = layout();
        paths.second.clone_from(&settings.second);
        let mut stage = Self {
            app: App::new(settings, paths.clone(), MEMORY),
            view: View::default(),
            now: Now {
                ms: 1_000_000,
                idle: Some(0),
                secs: START,
                zone: 8 * 3600,
                exposed: false,
            },
            files: FileLane::new(disk, paths.clone(), MEMORY),
            drafts: DraftLane::new(Store::new(disk, paths).files(), MEMORY),
            disk,
            answers: VecDeque::new(),
            wants: Vec::new(),
        };
        stage.settle();
        stage
    }

    /// Does the jobs but keeps the answers back.
    pub fn work(&mut self) {
        for (epoch, job) in self.app.take_jobs() {
            let done = match job {
                Job::File(job) => self.files.run(job, self.now.secs),
                Job::Draft(job) => self.drafts.run(job, self.now.secs),
                Job::Second(layout) => Some(second(self.disk, layout, self.now.secs)),
                Job::Outside(job) => Some(outside(self.disk, job)),
            };
            self.answers.extend(done.map(|d| (epoch, d)));
        }
    }

    pub fn settle(&mut self) {
        self.app.begin(self.now);
        loop {
            self.work();
            let Some((epoch, done)) = self.answers.pop_front() else {
                break;
            };
            self.app.done(epoch, done);
        }
        self.wants.extend(self.app.take_wants());
        self.place();
    }

    pub fn place(&mut self) {
        let bounds = Rect::new(0.0, 0.0, SIZE.0, SIZE.1);
        self.view.place(&mut self.app, bounds, &Fake);
    }

    pub fn pass(&mut self, seconds: u64) {
        // Awake all the while.
        for _ in 0..seconds.div_ceil(5) {
            self.now.ms += 5000;
            self.now.secs += 5;
            self.app.begin(self.now);
            self.app.tick();
            self.settle();
        }
    }

    pub fn act(&mut self, act: Act) {
        self.app.begin(self.now);
        self.app.act(act);
        self.settle();
    }

    /// Clicks the middle of the button, which has to be there.
    pub fn click(&mut self, act: Act) {
        // Scrolls to it if need be.
        self.view.mouse(&mut self.app, &Event::Wheel(100.0));
        self.place();
        for _ in 0..50 {
            let button = self.app.form.button(act);
            if button.is_none_or(|b| self.app.form.sees(b.rect)) {
                break;
            }
            self.view.mouse(&mut self.app, &Event::Wheel(-1.0));
            self.place();
        }
        let button = self.app.form.button(act);
        let button = button.unwrap_or_else(|| panic!("no button for {act:?}"));
        assert!(self.app.form.sees(button.rect), "{act:?} is out of view");
        assert!(!button.disabled, "{act:?} is disabled");
        let r = button.rect;
        self.click_at(r.x + r.w / 2.0, r.y + r.h / 2.0);
    }

    pub fn click_at(&mut self, x: f32, y: f32) {
        // As one who waits until a message is out of the way.
        if self.app.toast.rect().contains(x, y) {
            self.app.toast.hide();
        }
        self.app.begin(self.now);
        for event in [Event::Move(x, y), Event::Down(x, y), Event::Up(x, y)] {
            self.view.mouse(&mut self.app, &event);
            self.place();
        }
        self.settle();
    }

    pub fn key(&mut self, key: Key) {
        self.app.begin(self.now);
        self.app.key(key, false);
        self.settle();
    }

    /// Clicks into a box and types.
    pub fn fill(&mut self, slot: Slot, text: &str) {
        self.app.form.focus_input(slot);
        self.place();
        let r = self.app.form.frame_of(slot, &self.app.inputs);
        let r = r.unwrap_or_else(|| panic!("no box {slot:?}"));
        self.click_at(r.x + r.w / 2.0, r.y + r.h / 2.0);
        self.type_into(slot, text);
    }

    /// Types where the keyboard is, which has to be that box.
    pub fn type_into(&mut self, slot: Slot, text: &str) {
        self.app.begin(self.now);
        if self.app.secret_slot() == Some(slot) {
            self.app.letter('\u{7f}');
            text.chars().for_each(|c| self.app.letter(c));
        } else {
            assert_eq!(self.app.editing(), Some(slot));
            self.app.edited(text);
        }
        self.settle();
    }

    pub fn shapes(&mut self, theme: Theme) -> Vec<Shape> {
        self.place();
        let mut p = Painter::new(theme, 1.0, &Fake);
        self.view
            .paint(&mut self.app, &mut p, Rect::new(0.0, 0.0, SIZE.0, SIZE.1));
        p.finish()
    }

    /// Everything on show, one text per line.
    pub fn words(&mut self) -> String {
        let mut all = String::new();
        for shape in self.shapes(LIGHT) {
            if let Shape::Text(t) = shape {
                if t.text().contains(SECRET) {
                    assert!(t.is_sensitive());
                }
                all.push_str(t.text());
                all.push('\n');
            }
        }
        all
    }

    pub fn sees(&mut self, words: &str) {
        let all = self.words();
        assert!(all.contains(words), "no {words:?} in:\n{all}");
    }

    /// Makes a vault and confirms its recovery code, which is returned.
    pub fn make_vault(&mut self, password: &str) -> String {
        assert!(matches!(self.app.screen, Screen::New));
        self.fill(Slot::New, password);
        self.fill(Slot::Again, password);
        self.click(Act::Create);
        self.confirm_code()
    }

    pub fn confirm_code(&mut self) -> String {
        let Page::Code(Some(code)) = &self.app.page else {
            panic!("no code: {}", self.words());
        };
        let code = code.code.to_string();
        let groups: Vec<&str> = code.split('-').collect();
        let end = groups[groups.len() - 2..].join(" ").to_lowercase();
        self.fill(Slot::CodeEnd, &end);
        self.click(Act::ConfirmCode);
        assert_eq!(self.app.code_ok, Some(true));
        code
    }

    pub fn add(&mut self, title: &str, user: &str, secret: &str) {
        self.act(Act::NewEntry);
        self.fill(Slot::Title, title);
        self.fill(Slot::User, user);
        self.fill(Slot::Secret, secret);
        self.click(Act::Save);
        assert!(matches!(self.app.page, Page::Entry), "{}", self.words());
    }

    pub fn unlock(&mut self, password: &str) {
        assert!(
            matches!(self.app.screen, Screen::Gate { .. }),
            "{}",
            self.words()
        );
        self.type_into(Slot::Password, password);
        self.key(Key::Enter);
    }

    pub fn lock(&mut self) {
        self.act(Act::Lock);
        assert!(self.app.session.is_none());
    }

    pub fn secret_of_selected(&self) -> String {
        let value = self.app.value(fast_vault::app::Field::Secret);
        value.unwrap().to_string()
    }
}
