//! Where everything goes in the window, and drawing it.

use fast_ui::icons::Icon;
use fast_ui::input::Event;
use fast_ui::paint::{Font, Measure, Painter, Rect, Text};
use fast_ui::theme::{CONTROL, GAP};
use fast_ui::widgets::{Button, ButtonKind};

use crate::app::{Act, App, Reveal, Screen, Slot, instead};
use crate::form::Do;
use crate::menu::Menu;
use crate::pages;

const SIDE: f32 = 320.0;
const PAD: f32 = 3.0 * GAP;
/// Lines of text longer than this are hard to read.
const WIDEST: f32 = 640.0;
const GATE: f32 = 460.0;
/// What warnings leave of the list.
const LEAST: f32 = 120.0;

/// The buttons and warnings of the left side.
#[derive(Default)]
pub struct Side {
    buttons: Vec<Do<Act>>,
    alerts: Vec<Do<Act>>,
    rect: Rect,
}

impl Side {
    fn fill(&mut self, app: &App) {
        let old: Vec<Do<Act>> = self
            .buttons
            .drain(..)
            .chain(self.alerts.drain(..))
            .collect();
        let keep = |mut new: Do<Act>| {
            // Keeps what is being pressed.
            if let Some(was) = old.iter().find(|o| o.act == new.act) {
                let label = std::mem::take(&mut new.button.label);
                new.button = was.button.clone();
                new.button.label = label;
            }
            new
        };
        let groups = app.vault().map(|v| v.groups()).unwrap_or_default();
        let group = app
            .group
            .and_then(|id| groups.into_iter().find(|g| g.id == id));
        let group = group.map_or("所有項目".into(), |g| match g.in_bin {
            true => "資源回收筒".into(),
            false => g.name,
        });
        let icon = |act: Act, icon: Icon, name: &str| Do {
            act,
            button: Button::icon_only(icon, name),
        };
        let folder = Do {
            act: Act::Groups,
            button: Button::new(&short(&group), ButtonKind::Normal).with_icon(Icon::Folder),
        };
        let words = |act: Act, label: &str| Do {
            act,
            button: Button::new(label, ButtonKind::Normal),
        };
        self.buttons = [
            folder,
            icon(Act::NewEntry, Icon::Plus, "新增項目"),
            words(Act::Menu, "選單"),
            words(Act::Lock, "鎖定"),
        ]
        .into_iter()
        .map(keep)
        .collect();
        let alerts = pages::alerts(app);
        self.alerts = alerts
            .into_iter()
            .map(|(alert, words)| keep(pages::alert_row(alert, &words)))
            .collect();
    }

    fn event(&mut self, event: &Event) -> Option<Act> {
        let mut hit = None;
        for b in self.buttons.iter_mut().chain(&mut self.alerts) {
            if b.button.event(event) {
                hit = Some(b.act);
            }
        }
        hit
    }
}

/// Group names can be long; the button shows their beginning.
fn short(name: &str) -> String {
    const MOST: usize = 8;
    match name.chars().count() > MOST {
        true => name.chars().take(MOST - 1).chain(['…']).collect(),
        false => name.into(),
    }
}

/// Draws, and once more at once if that failed only because what was drawn
/// on was lost. Any other failure waits, or it would come again and again.
pub fn draw_again<E>(
    mut draw: impl FnMut() -> Result<(), E>,
    lost: impl Fn(&E) -> bool,
) -> Result<(), E> {
    match draw() {
        Err(e) if lost(&e) => draw(),
        drawn => drawn,
    }
}

#[derive(Default)]
pub struct View {
    side: Side,
    /// The last press closed the menu, so a second click of it is for nothing.
    closed: bool,
}

impl View {
    pub fn place(&mut self, app: &mut App, bounds: Rect, m: &dyn Measure) {
        if !matches!(app.screen, Screen::Main) {
            let w = GATE.min(bounds.w - 2.0 * PAD).max(0.0);
            let x = bounds.x + ((bounds.w - w) / 2.0).floor();
            let top = (bounds.h * 0.12).floor().min(80.0);
            let area = Rect::new(x, bounds.y + top, w, (bounds.h - top - PAD).max(0.0));
            app.form.place(area, &mut app.inputs, m);
            app.toast.place(bounds, m);
            return;
        }
        let side = SIDE.min((bounds.w * 0.42).floor());
        self.side.rect = Rect::new(bounds.x, bounds.y, side, bounds.h);
        let (x, w) = (bounds.x + PAD, (side - 2.0 * PAD).max(0.0));
        let mut y = bounds.y + PAD;
        self.side.fill(app);
        // The last two at the right edge.
        let mut left = x;
        let mut right = x + w;
        let split = self.side.buttons.len().saturating_sub(2);
        for b in self.side.buttons.iter_mut().skip(split).rev() {
            let wide = b.button.width(m);
            right -= wide;
            b.button.rect = Rect::new(right, y, wide, CONTROL);
            right -= GAP;
        }
        // The first gives way if there is no room for its whole name.
        let first: Vec<f32> = self
            .side
            .buttons
            .iter()
            .take(split)
            .map(|b| b.button.width(m) + GAP)
            .collect();
        let mut over = (left + first.iter().sum::<f32>() - GAP - right).max(0.0);
        for (b, wide) in self.side.buttons.iter_mut().zip(first) {
            b.button.rect = Rect::new(left, y, (wide - GAP - over).max(0.0), CONTROL);
            left += (wide - over).max(0.0);
            over = 0.0;
        }
        y += CONTROL + 2.0 * GAP;
        if let Some(search) = app.inputs.get_mut(&Slot::Search) {
            y += search.place(x, y, w, m) + 2.0 * GAP;
        }
        let mut bottom = bounds.bottom() - PAD;
        // The most urgent come first, and the list keeps some room.
        let most = ((bottom - y - LEAST) / (CONTROL + GAP)).max(1.0);
        self.side.alerts.truncate(most as usize);
        for b in self.side.alerts.iter_mut().rev() {
            bottom -= CONTROL;
            b.button.rect = Rect::new(x, bottom, w, CONTROL);
            bottom -= GAP;
        }
        app.list.set_rect(Rect::new(x, y, w, (bottom - y).max(0.0)));
        let room = bounds.right() - side - 2.0 * PAD;
        let area = Rect::new(
            bounds.x + side + PAD,
            bounds.y + PAD,
            room.clamp(0.0, WIDEST),
            (bounds.h - 2.0 * PAD).max(0.0),
        );
        app.form.place(area, &mut app.inputs, m);
        if let Some(menu) = &mut app.menu {
            menu.place(bounds);
        }
        app.toast.place(bounds, m);
    }

    pub fn mouse(&mut self, app: &mut App, event: &Event) {
        match event {
            Event::Down(..) => self.closed = false,
            Event::DoubleClick(..) if self.closed => return app.used(),
            _ => {}
        }
        if matches!(app.screen, Screen::Main) {
            // Under the menu or a message the buttons only let go.
            let below = match app.menu.is_some() || app.over_toast() {
                true => instead(event),
                false => *event,
            };
            if let Some(act) = self.side.event(&below) {
                app.from_side(act);
                return;
            }
        }
        let menu = app.menu.is_some();
        app.mouse(event);
        if menu && app.menu.is_none() {
            self.closed = true;
        }
    }

    /// Where the system's edit control goes, if anywhere, for which box.
    pub fn edit_rect(&self, app: &App) -> Option<(Slot, Rect)> {
        let slot = app.editing()?;
        if slot == Menu::SLOT {
            return Some((slot, app.menu.as_ref()?.edit_rect()?));
        }
        let rect = app.inputs.get(&slot)?.edit_rect();
        (slot == Slot::Search || app.form.sees(rect)).then_some((slot, rect))
    }

    pub fn paint(&self, app: &mut App, p: &mut Painter, bounds: Rect) {
        let t = p.theme;
        p.fill(bounds, 0.0, t.bg);
        let revealed = match app.reveal() {
            Some(Reveal::Typed(slot)) => Some(slot),
            _ => None,
        };
        if !matches!(app.screen, Screen::Main) {
            app.form.paint(p, &app.inputs, revealed);
            app.toast.paint(p);
            return;
        }
        let side = self.side.rect;
        p.fill(side, 0.0, t.surface);
        p.fill(
            Rect::new(side.right() - 1.0, side.y, 1.0, side.h),
            0.0,
            t.line,
        );
        self.side.buttons.iter().for_each(|b| b.button.paint(p));
        if let Some(search) = app.inputs.get(&Slot::Search) {
            search.paint(p, app.editing() == Some(Slot::Search), false);
        }
        app.list.paint(p, &app.lines);
        for b in &self.side.alerts {
            let r = b.button.rect;
            p.hairline(r.x, r.y - GAP / 2.0, r.w);
            if let Some(icon) = b.button.icon {
                p.icon(Rect::new(r.x, r.y, CONTROL, r.h), icon, t.warning);
            }
            let words = Rect::new(r.x + CONTROL, r.y, r.w - CONTROL, r.h);
            p.text(Text::new(words, &b.button.label, Font::Body, t.text).sensitive());
        }
        app.form.paint(p, &app.inputs, revealed);
        if let Some(mut menu) = app.menu.take() {
            menu.paint(p);
            app.menu = Some(menu);
        }
        app.toast.paint(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_lost_is_drawn_once_more_and_no_other_failure() {
        for (results, drawn, ends) in [
            ([Ok(()), Ok(())], 1, Ok(())),
            ([Err("lost"), Ok(())], 2, Ok(())),
            ([Err("lost"), Err("lost")], 2, Err("lost")),
            ([Err("other"), Ok(())], 1, Err("other")),
        ] {
            let mut times = 0;
            let draw = || {
                times += 1;
                results[times - 1]
            };
            assert_eq!(draw_again(draw, |e| *e == "lost"), ends);
            assert_eq!(times, drawn);
        }
    }
}
