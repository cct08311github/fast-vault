//! One column of texts, buttons and input boxes: every page of the window is
//! one of these. A page says what it consists of; placing, drawing, the
//! mouse and the order of the Tab key are the same for all of them.

use std::collections::BTreeMap;

use fast_ui::icons::{self, Icon};
use fast_ui::input::{Event, Key};
use fast_ui::paint::{Font, Measure, Painter, Rect, Text};
use fast_ui::theme::{CONTROL, CORNER, FOCUS, GAP};
use fast_ui::widgets::{
    Axis, Button, ButtonKind, Card, CardKind, Field, FieldAction, Focus, Scrollbar, next_focus,
};

use crate::typed::Typed;

const LINES: f32 = 116.0;
const BULLET: &str = "\u{2022}";

/// How a box is typed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// By a system edit control, so that input methods work.
    Line,
    Lines,
    /// By us alone, shown as dots.
    Secret,
}

pub struct Input {
    pub text: Typed,
    pub kind: Kind,
    pub label: String,
    pub hint: String,
    pub error: Option<String>,
    field: Field,
    lines: Rect,
}

impl Input {
    pub fn new(kind: Kind, label: &str, hint: &str) -> Self {
        Self {
            text: match kind {
                Kind::Secret => Typed::secret(),
                _ => Typed::note(),
            },
            kind,
            label: label.into(),
            hint: hint.into(),
            error: None,
            field: Field::default(),
            lines: Rect::default(),
        }
    }

    pub fn with(mut self, text: &str) -> Self {
        self.text.set(text);
        self
    }

    /// Where typing goes.
    pub fn edit_rect(&self) -> Rect {
        match self.kind {
            Kind::Lines => self.lines.inset(2.0 * GAP),
            _ => self.field.edit_rect(),
        }
    }

    pub fn over(&self, x: f32, y: f32) -> bool {
        self.frame().contains(x, y)
    }

    pub fn place(&mut self, x: f32, y: f32, w: f32, m: &dyn Measure) -> f32 {
        self.field.label.clone_from(&self.label);
        self.field.placeholder.clone_from(&self.hint);
        self.field.error.clone_from(&self.error);
        if self.kind != Kind::Lines {
            return self.field.place(x, y, w, m);
        }
        let top = Font::Body.line() + GAP;
        self.lines = Rect::new(x, y + top, w, LINES);
        top + LINES
    }

    fn frame(&self) -> Rect {
        match self.kind {
            Kind::Lines => self.lines,
            _ => self.field.box_rect(),
        }
    }

    pub fn paint(&self, p: &mut Painter, focused: bool, revealed: bool) {
        let t = p.theme;
        if self.kind == Kind::Lines {
            let label = Rect::new(
                self.lines.x,
                self.lines.y - GAP - Font::Body.line(),
                self.lines.w,
                Font::Body.line(),
            );
            p.text(Text::new(label, &self.label, Font::Body, t.text));
            p.fill(self.lines, CORNER, t.control);
            let (width, edge) = match focused {
                true => (FOCUS, t.accent),
                false => (1.0, t.border),
            };
            p.frame(self.lines, CORNER, width, edge);
            if !focused {
                let at = self.edit_rect();
                p.clip(at, |p| {
                    p.text(Text::wrapped(at, &self.text, Font::Body, t.text).sensitive());
                });
            }
            return;
        }
        let mut field = self.field.clone();
        field.filled = !self.text.is_empty();
        field.focused = focused;
        if self.kind == Kind::Line {
            field.shown = (!focused).then(|| self.text.to_string());
            field.paint(p);
            return;
        }
        field.masked = true;
        if !focused && !revealed {
            field.paint(p);
            return;
        }
        // Dots for what is there, and a caret after the last one.
        field.focused = true;
        field.paint(p);
        let at = self.edit_rect();
        p.clip(at, |p| {
            let dots;
            let shown: &str = match revealed {
                true => &self.text,
                false => {
                    dots = BULLET.repeat(self.text.chars().count());
                    &dots
                }
            };
            let wide = p.measure_sensitive(shown, Font::Mono, None).0;
            // The end stays in sight.
            let x = at.x - (wide + GAP - at.w).max(0.0);
            let line = Rect::new(x, at.y, wide + GAP, at.h);
            p.text(Text::new(line, shown, Font::Mono, t.text).sensitive());
            if focused {
                p.fill(
                    Rect::new(x + wide + 1.0, at.y + 2.0, 1.0, at.h - 4.0),
                    0.0,
                    t.text,
                );
            }
        });
    }
}

pub type Inputs<S> = BTreeMap<S, Input>;

/// A button and what it means.
#[derive(Clone)]
pub struct Do<A> {
    pub act: A,
    pub button: Button,
}

pub fn act<A>(act: A, label: &str, kind: ButtonKind) -> Do<A> {
    Do {
        act,
        button: Button::new(label, kind),
    }
}

impl<A> Do<A> {
    pub fn icon(mut self, icon: Icon) -> Self {
        self.button = self.button.with_icon(icon);
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.button.disabled = disabled;
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Dim,
    Problem,
}

/// The value of a field that is only shown.
pub enum Shown {
    Text(String),
    Mono(String),
    Dots,
    /// While the button is held.
    Open(zeroize::Zeroizing<String>),
}

pub enum Part<A, S> {
    Text(String, Font, Tone),
    /// In a frame of its own, to be written down.
    Code(zeroize::Zeroizing<String>),
    Buttons(Vec<Do<A>>),
    Input(S),
    Value(String, Shown, Vec<Do<A>>),
    Card(Card, Vec<A>),
    /// A line to click on, with a mark if it can be on or off.
    Choice(Do<A>, String, Option<bool>),
    Gap(f32),
}

struct Placed<A, S> {
    part: Part<A, S>,
    rect: Rect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop<A, S> {
    Act(A),
    Input(S),
}

pub struct Form<A, S> {
    parts: Vec<Placed<A, S>>,
    focus: Option<(Stop<A, S>, Focus)>,
    area: Rect,
    bar: Scrollbar,
    /// Where the pointer was last seen.
    pointer: Option<(f32, f32)>,
    /// The act whose button is held down, for what shows only so long.
    held: Option<A>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Hit<A, S> {
    Act(A),
    Focus(S),
}

impl<A: Copy + PartialEq, S: Copy + Ord> Default for Form<A, S> {
    fn default() -> Self {
        Self {
            parts: Vec::new(),
            focus: None,
            area: Rect::default(),
            bar: Scrollbar::new(Axis::Vertical),
            pointer: None,
            held: None,
        }
    }
}

impl<A: Copy + PartialEq, S: Copy + Ord> Form<A, S> {
    /// Another page: nothing of the old one stays.
    pub fn open(&mut self, parts: Vec<Part<A, S>>) {
        let (area, pointer) = (self.area, self.pointer);
        *self = Self {
            area,
            pointer,
            ..Self::default()
        };
        self.renew(parts);
    }

    /// The same page with changed content. A button that is still there keeps
    /// being pressed and focused.
    pub fn renew(&mut self, parts: Vec<Part<A, S>>) {
        let old = std::mem::take(&mut self.parts);
        let mut old: Vec<Do<A>> = old.into_iter().flat_map(|p| buttons(p.part)).collect();
        self.parts = parts
            .into_iter()
            .map(|mut part| {
                for (act, button) in buttons_mut(&mut part) {
                    if let Some(at) = old.iter().position(|o| o.act == *act) {
                        let mut kept = old.swap_remove(at).button;
                        kept.label.clone_from(&button.label);
                        kept.kind = button.kind;
                        kept.icon = button.icon;
                        kept.disabled = button.disabled;
                        *button = kept;
                    }
                }
                Placed {
                    part,
                    rect: Rect::default(),
                }
            })
            .collect();
        if let Some((stop, _)) = self.focus
            && !self.stops().contains(&stop)
        {
            self.focus = None;
            self.held = None;
        }
    }

    fn stops(&self) -> Vec<Stop<A, S>> {
        let mut stops = Vec::new();
        for placed in &self.parts {
            match &placed.part {
                Part::Input(slot) => stops.push(Stop::Input(*slot)),
                part => {
                    let usable = buttons_of(part).into_iter().filter(|(_, b)| !b.disabled);
                    stops.extend(usable.map(|(a, _)| Stop::Act(a)));
                }
            }
        }
        stops
    }

    pub fn focused_input(&self) -> Option<S> {
        match self.focus {
            Some((Stop::Input(slot), _)) => Some(slot),
            _ => None,
        }
    }

    pub fn has_focus(&self) -> bool {
        self.focus.is_some()
    }

    pub fn blur(&mut self) {
        self.set_focus(None);
    }

    pub fn focus_input(&mut self, slot: S) {
        self.set_focus(Some((Stop::Input(slot), Focus::Keyboard)));
    }

    /// The first stop, or with `back` the last. False if there is none.
    pub fn enter(&mut self, back: bool) -> bool {
        let stops = self.stops();
        let stop = if back { stops.last() } else { stops.first() };
        self.set_focus(stop.map(|s| (*s, Focus::Keyboard)));
        stop.is_some()
    }

    /// Tab. False if it leaves the form at its end.
    pub fn tab(&mut self, back: bool) -> bool {
        let stops = self.stops();
        let at = self
            .focus
            .and_then(|(f, _)| stops.iter().position(|s| *s == f));
        let end = if back {
            0
        } else {
            stops.len().saturating_sub(1)
        };
        if at.is_none() {
            return self.enter(back);
        }
        if at == Some(end) {
            self.blur();
            return false;
        }
        let next = next_focus(at, stops.len(), back, |_| true);
        self.set_focus(
            next.and_then(|n| stops.get(n))
                .map(|s| (*s, Focus::Keyboard)),
        );
        true
    }

    fn set_focus(&mut self, focus: Option<(Stop<A, S>, Focus)>) {
        self.focus = focus;
        self.held = None;
        for placed in &mut self.parts {
            for (act, button) in buttons_mut(&mut placed.part) {
                button.focus = match focus {
                    Some((Stop::Act(f), how)) if f == *act => how,
                    _ => Focus::None,
                };
            }
        }
        if let Some((stop, Focus::Keyboard)) = focus {
            self.reveal(stop);
        }
    }

    fn reveal(&mut self, stop: Stop<A, S>) {
        let rect = self.parts.iter().find_map(|p| match (&p.part, stop) {
            (Part::Input(s), Stop::Input(f)) => (*s == f).then_some(p.rect),
            (part, Stop::Act(f)) => buttons_of(part)
                .into_iter()
                .find(|(a, _)| *a == f)
                .map(|(_, b)| b.rect),
            _ => None,
        });
        let Some(rect) = rect.filter(|_| self.area.h > 0.0) else {
            return;
        };
        let top = self.bar.offset() + f64::from(rect.y - self.area.y);
        let bottom = top + f64::from(rect.h + 2.0 * GAP);
        let to = self.bar.offset().max(bottom - f64::from(self.area.h));
        self.bar.scroll_to(to.min(top - f64::from(2.0 * GAP)));
    }

    /// The button being held, if the pointer is still on it.
    pub fn held(&self) -> Option<A> {
        self.held
    }

    pub fn place(&mut self, area: Rect, inputs: &mut Inputs<S>, m: &dyn Measure) {
        if self.lay(area, inputs, m) {
            self.lay(area, inputs, m);
        }
    }

    /// True if there is less to scroll than before, which moves everything.
    fn lay(&mut self, area: Rect, inputs: &mut Inputs<S>, m: &dyn Measure) -> bool {
        self.area = area;
        let w = (area.w - Scrollbar::WIDTH - 2.0 * GAP).max(1.0);
        let x = area.x + 1.0 * GAP;
        let start = area.y - self.bar.offset() as f32 + GAP;
        let mut y = start;
        for placed in &mut self.parts {
            let h = match &mut placed.part {
                Part::Gap(h) => *h - 2.0 * GAP,
                Part::Text(text, font, _) => {
                    m.measure(text, *font, Some(w)).1.max(font.line()).ceil()
                }
                Part::Code(_) => 3.0 * Font::Mono.line() + 4.0 * GAP,
                Part::Buttons(all) => flow(all, x, y, w, m),
                Part::Input(slot) => match inputs.get_mut(slot) {
                    Some(input) => input.place(x, y, w, m),
                    None => 0.0,
                },
                Part::Value(_, value, all) => {
                    let side: f32 = all.iter().map(|b| b.button.width(m) + GAP).sum();
                    let mut bx = x + w - side + GAP;
                    let top = y + Font::Small.line();
                    let room = (w - side - 2.0 * GAP).max(1.0);
                    let text = match value {
                        Shown::Text(t) => m.measure_sensitive(t, Font::Body, Some(room)).1,
                        Shown::Mono(t) => m.measure_sensitive(t, Font::Mono, Some(room)).1,
                        Shown::Open(t) => m.measure_sensitive(t, Font::Mono, Some(room)).1,
                        Shown::Dots => 0.0,
                    };
                    let h = text.ceil().max(CONTROL);
                    for b in all {
                        let width = b.button.width(m);
                        b.button.rect = Rect::new(bx, top, width, CONTROL);
                        bx += width + GAP;
                    }
                    Font::Small.line() + h
                }
                Part::Card(card, _) => card.place(x, y, w, m),
                Part::Choice(b, detail, _) => {
                    let h = match detail.is_empty() {
                        true => CONTROL,
                        false => {
                            let room = (w - 12.0 * GAP).max(1.0);
                            let d = m.measure(detail, Font::Small, Some(room)).1;
                            Font::Body.line() + d.max(Font::Small.line()).ceil() + 3.0 * GAP
                        }
                    };
                    b.button.rect = Rect::new(x, y, w, h);
                    h
                }
            };
            placed.rect = Rect::new(x, y, w, h.max(0.0));
            y += h + 2.0 * GAP;
        }
        self.bar.rect = Rect::new(
            area.right() - Scrollbar::WIDTH,
            area.y,
            Scrollbar::WIDTH,
            area.h,
        );
        let before = self.bar.offset();
        self.bar
            .set_range(f64::from(y - start + GAP), f64::from(area.h));
        self.bar.offset() != before
    }

    /// Whether a place is in sight, so that an edit control may be put there.
    pub fn sees(&self, rect: Rect) -> bool {
        rect.y >= self.area.y && rect.bottom() <= self.area.bottom()
    }

    pub fn event(&mut self, event: &Event, inputs: &mut Inputs<S>) -> Option<Hit<A, S>> {
        match *event {
            Event::Move(x, y) => self.pointer = Some((x, y)),
            Event::Leave => self.pointer = None,
            Event::Wheel(notches) => {
                self.held = None;
                let step = f64::from(notches) * 3.0 * f64::from(CONTROL);
                self.bar.scroll_to(self.bar.offset() - step);
                return None;
            }
            Event::Key(key) => return self.key(key),
            _ => {}
        }
        let was = self.bar.offset();
        self.bar.event(event);
        let on_bar = matches!(*event, Event::Down(x, y) if self.bar.needed() && self.bar.rect.contains(x, y));
        let outside = matches!(*event, Event::Down(x, y) | Event::DoubleClick(x, y) if !self.area.contains(x, y));
        if self.bar.offset() != was || on_bar || outside {
            self.held = None;
            return None;
        }
        let mut hit = None;
        let mut held = None;
        for placed in &mut self.parts {
            if let Part::Input(slot) = &placed.part {
                let Some(input) = inputs.get_mut(slot) else {
                    continue;
                };
                let pressed = match input.kind {
                    Kind::Lines => {
                        matches!(*event, Event::Down(x, y) if input.lines.contains(x, y))
                    }
                    _ => input.field.event(event) == Some(FieldAction::Focus),
                };
                if pressed {
                    hit = Some(Hit::Focus(*slot));
                }
                continue;
            }
            for (act, button) in buttons_mut(&mut placed.part) {
                let down = matches!(*event, Event::Down(x, y) | Event::DoubleClick(x, y) if button.rect.contains(x, y));
                if down && !button.disabled {
                    held = Some(*act);
                }
                if button.event(event) {
                    hit = Some(Hit::Act(*act));
                }
            }
        }
        match *event {
            Event::Down(..) | Event::DoubleClick(..) => {
                match (&hit, held) {
                    (Some(Hit::Focus(slot)), _) => {
                        self.set_focus(Some((Stop::Input(*slot), Focus::Pointer)));
                    }
                    (_, Some(act)) => self.set_focus(Some((Stop::Act(act), Focus::Pointer))),
                    _ => self.set_focus(None),
                }
                self.held = held;
            }
            Event::Up(..) | Event::CaptureLost | Event::Leave => self.held = None,
            // The mouse has left what it holds down. The keyboard has not.
            Event::Move(x, y) if matches!(self.focus, Some((_, Focus::Pointer))) => {
                let on = |act| self.button(act).is_some_and(|b| b.rect.contains(x, y));
                self.held = self.held.filter(|act| on(*act));
            }
            _ => {}
        }
        hit
    }

    fn key(&mut self, key: Key) -> Option<Hit<A, S>> {
        let page = f64::from(self.area.h) * 0.9;
        match key {
            Key::PageDown => self.bar.scroll_to(self.bar.offset() + page),
            Key::PageUp => self.bar.scroll_to(self.bar.offset() - page),
            Key::Enter | Key::Space => {
                let Some((Stop::Act(act), _)) = self.focus else {
                    return None;
                };
                // Space held down is like the mouse held down.
                self.held = Some(act);
                return Some(Hit::Act(act));
            }
            _ => {}
        }
        None
    }

    pub fn key_up(&mut self) {
        self.held = None;
    }

    pub fn paint(&self, p: &mut Painter, inputs: &Inputs<S>, revealed: Option<S>) {
        p.clip(self.area, |p| {
            for placed in &self.parts {
                let r = placed.rect;
                if r.bottom() < self.area.y || r.y > self.area.bottom() {
                    continue;
                }
                self.paint_part(p, placed, inputs, revealed);
            }
        });
        self.bar.paint(p);
    }

    fn paint_part(
        &self,
        p: &mut Painter,
        placed: &Placed<A, S>,
        inputs: &Inputs<S>,
        revealed: Option<S>,
    ) {
        let (t, r) = (p.theme, placed.rect);
        match &placed.part {
            Part::Gap(_) => {}
            Part::Text(text, font, tone) => {
                let color = match tone {
                    Tone::Plain => t.text,
                    Tone::Dim => t.text_dim,
                    Tone::Problem => t.error,
                };
                p.text(Text::wrapped(r, text, *font, color).sensitive());
            }
            Part::Code(code) => {
                p.fill(r, CORNER, t.surface);
                p.frame(r, CORNER, 1.0, t.border);
                let mut line = Rect::new(r.x, r.y + 2.0 * GAP, r.w, Font::Mono.line());
                for text in crate::words::code_lines(code, " - ") {
                    p.text(
                        Text::new(line, &text, Font::Mono, t.text)
                            .centered()
                            .sensitive(),
                    );
                    line.y += line.h;
                }
            }
            Part::Buttons(all) => all.iter().for_each(|b| b.button.paint(p)),
            Part::Input(slot) => {
                if let Some(input) = inputs.get(slot) {
                    let focused = self.focused_input() == Some(*slot);
                    input.paint(p, focused, revealed == Some(*slot));
                }
            }
            Part::Value(label, value, all) => {
                let small = Font::Small.line();
                let head = Rect::new(r.x, r.y, r.w, small);
                p.text(Text::new(head, label, Font::Small, t.text_dim).sensitive());
                let right = all.first().map_or(r.right(), |b| b.button.rect.x);
                let room = Rect::new(r.x, r.y + small, right - r.x - 2.0 * GAP, r.h - small);
                let (text, font) = match value {
                    Shown::Text(text) => (text.as_str(), Font::Body),
                    Shown::Mono(text) => (text.as_str(), Font::Mono),
                    Shown::Open(text) => (text.as_str(), Font::Mono),
                    Shown::Dots => (
                        "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}",
                        Font::Mono,
                    ),
                };
                let high = p.measure_sensitive(text, font, Some(room.w)).1.ceil();
                let down = ((CONTROL - high) / 2.0).max(0.0).floor();
                let at = Rect::new(room.x, room.y + down, room.w, room.h - down);
                p.text(Text::wrapped(at, text, font, t.text).sensitive());
                all.iter().for_each(|b| b.button.paint(p));
            }
            Part::Card(card, _) => card.paint(p),
            Part::Choice(b, detail, on) => {
                let over = self.pointer.is_some_and(|(x, y)| r.contains(x, y));
                p.fill(r, CORNER, if over { t.hover } else { t.surface });
                p.frame(r, CORNER, 1.0, if over { t.accent } else { t.line });
                if b.button.focus == Focus::Keyboard {
                    p.frame(r, CORNER, FOCUS, t.accent);
                }
                let mut left = r.x + 3.0 * GAP;
                if let Some(on) = on {
                    let side = icons::SIZE;
                    let mark = Rect::new(left, r.y + (r.h - side) / 2.0, side, side);
                    p.frame(mark, 3.0, 1.0, t.border);
                    if *on {
                        p.mark(mark.inset(3.0), 2.0, t.accent);
                    }
                    left += side + 2.0 * GAP;
                } else if let Some(icon) = b.button.icon {
                    p.icon(Rect::new(left, r.y, icons::SIZE, r.h), icon, t.text_dim);
                    left += icons::SIZE + 2.0 * GAP;
                }
                let w = r.right() - left - 2.0 * GAP;
                let line = Font::Body.line();
                let ink = if b.button.disabled {
                    t.text_disabled
                } else {
                    t.text
                };
                if detail.is_empty() {
                    let at = Rect::new(left, r.y, w, r.h);
                    p.text(Text::new(at, &b.button.label, Font::Body, ink).sensitive());
                } else {
                    let at = Rect::new(left, r.y + GAP, w, line);
                    p.text(Text::new(at, &b.button.label, Font::Body, ink).sensitive());
                    let under = Rect::new(left, r.y + GAP + line, w, r.h - line - 2.0 * GAP);
                    p.text(Text::wrapped(under, detail, Font::Small, t.text_dim).sensitive());
                }
            }
        }
    }

    /// The box around an input, for tests and pictures.
    pub fn frame_of(&self, slot: S, inputs: &Inputs<S>) -> Option<Rect> {
        inputs.get(&slot).map(Input::frame)
    }

    /// Where the button of an act is, for tests.
    pub fn button(&self, act: A) -> Option<&Button> {
        let mut all = self.parts.iter().flat_map(|p| buttons_of(&p.part));
        all.find(|(a, _)| *a == act).map(|(_, b)| b)
    }
}

fn flow<A>(all: &mut [Do<A>], x: f32, y: f32, w: f32, m: &dyn Measure) -> f32 {
    let (mut bx, mut by) = (x, y);
    for b in all {
        let width = b.button.width(m).min(w);
        if bx > x && bx + width > x + w {
            (bx, by) = (x, by + CONTROL + 2.0 * GAP);
        }
        b.button.rect = Rect::new(bx, by, width, CONTROL);
        bx += width + 2.0 * GAP;
    }
    by + CONTROL - y
}

fn buttons<A: Copy, S>(part: Part<A, S>) -> Vec<Do<A>> {
    match part {
        Part::Buttons(all) | Part::Value(_, _, all) => all,
        Part::Choice(b, _, _) => vec![b],
        Part::Card(card, acts) => {
            let pairs = acts.into_iter().zip(card.buttons);
            pairs.map(|(act, button)| Do { act, button }).collect()
        }
        _ => Vec::new(),
    }
}

fn buttons_of<A: Copy, S>(part: &Part<A, S>) -> Vec<(A, &Button)> {
    match part {
        Part::Buttons(all) | Part::Value(_, _, all) => {
            all.iter().map(|b| (b.act, &b.button)).collect()
        }
        Part::Choice(b, _, _) => vec![(b.act, &b.button)],
        Part::Card(card, acts) => acts.iter().copied().zip(&card.buttons).collect(),
        _ => Vec::new(),
    }
}

fn buttons_mut<A, S>(part: &mut Part<A, S>) -> Vec<(&A, &mut Button)> {
    match part {
        Part::Buttons(all) | Part::Value(_, _, all) => {
            all.iter_mut().map(|b| (&b.act, &mut b.button)).collect()
        }
        Part::Choice(b, _, _) => vec![(&b.act, &mut b.button)],
        Part::Card(card, acts) => acts.iter().zip(&mut card.buttons).collect(),
        _ => Vec::new(),
    }
}

/// A message with buttons.
pub fn card<A, S>(
    kind: CardKind,
    title: &str,
    reason: &str,
    next: &str,
    all: Vec<Do<A>>,
) -> Part<A, S> {
    let (acts, buttons) = all.into_iter().map(|d| (d.act, d.button)).unzip();
    Part::Card(Card::new(kind, title, reason, next, buttons), acts)
}
