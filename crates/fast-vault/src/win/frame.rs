//! The window: hands events to the [`App`], draws what it says, and does what
//! it wants done.
//!
//! The state is borrowed while an event is handled. Whatever makes Windows
//! send this window messages in return finds it busy and changes nothing;
//! questions to the user, which go on for long, come after.

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fast_ui::d2d::{EditStyle, Renderer, notification_time, wheel_step};
use fast_ui::input::{Event, Key};
use fast_ui::paint::{Font, Painter, Rect};
use fast_ui::theme::{DARK, Theme};
use vault_store::names::Layout;
use vault_win::clipboard::{Copied, clear, copy};
use vault_win::disk::WinDisk;
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Direct2D::Common::D2D_SIZE_U;
use windows::Win32::Graphics::Direct2D::*;
use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, HDC, InvalidateRect, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
    UpdateWindow, ValidateRect,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Power::{
    POWERBROADCAST_SETTING, RegisterPowerSettingNotification, RegisterSuspendResumeNotification,
};
use windows::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows::Win32::System::SystemServices::GUID_CONSOLE_DISPLAY_STATE;
use windows::Win32::UI::Controls::WM_MOUSELEAVE;
use windows::Win32::UI::HiDpi::*;
use windows::Win32::UI::Input::Ime::{HIMC, ImmAssociateContext};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, Error, PCWSTR, Result, w};

use super::edit::{self, Edit, same};
use super::lanes::{Lanes, Paper};
use super::{asks, memory, now, raw, theme};
use crate::app::{App, Slot, Want};
use crate::form::Kind;
use crate::settings::Settings;
use crate::view::{View, draw_again};

pub const CLASS: PCWSTR = w!("FastVault");
const TIMER: usize = 1;
const NO_DIALOG: &str = "選擇檔案的視窗沒有打開";
/// Posted by the lanes.
const ARRIVED: u32 = WM_APP + 1;
/// How long clearing the clipboard is tried, in milliseconds.
const CLEARING: u64 = 5000;
/// How long the session may end while the last draft is written.
const LAST: Duration = Duration::from_secs(4);

struct Frame {
    hwnd: HWND,
    app: App,
    view: View,
    lanes: Lanes,
    renderer: Renderer,
    d2d: ID2D1Factory,
    target: Option<ID2D1HwndRenderTarget>,
    theme: Theme,
    scale: f32,
    line: Edit,
    notes: Edit,
    /// Whose text the visible control has.
    shown: Option<Slot>,
    copied: Option<Copied>,
    /// The clipboard is to be cleared, but was busy; until when to try.
    clearing: Option<u64>,
    /// The first half of a character outside the basic plane.
    high: Option<u16>,
}

thread_local! {
    static FRAME: RefCell<Option<Frame>> = const { RefCell::new(None) };
    /// Apart from the state, because the controls ask for their colours while
    /// it is busy.
    static STYLE: RefCell<Option<EditStyle>> = const { RefCell::new(None) };
}

/// Windows said to lock while the state was busy.
static LOCK: AtomicBool = AtomicBool::new(false);
/// Something could not be drawn, and is to be tried again.
static AGAIN: AtomicBool = AtomicBool::new(false);
/// The mouse is let go of by us, which is no reason to give up a click.
static RELEASING: AtomicBool = AtomicBool::new(false);

fn with<T>(f: impl FnOnce(&mut Frame) -> T) -> Option<T> {
    FRAME.with(|a| a.try_borrow_mut().ok()?.as_mut().map(f))
}

/// Handles an event, unless the time to lock has come, which goes first.
fn update<T>(f: impl FnOnce(&mut Frame) -> T) -> Option<T> {
    follow(|frame, locked| (!locked).then(|| f(frame))).flatten()
}

/// Handles an event and does what comes of it. `f` is told if it has just
/// been locked.
fn follow<T>(f: impl FnOnce(&mut Frame, bool) -> T) -> Option<T> {
    let (result, wants) = with(|frame| {
        let mut locked = frame.app.begin(now());
        if LOCK.swap(false, Ordering::Relaxed) {
            frame.app.lock();
            locked = true;
        }
        // Before what may copy something else.
        frame.by_hand();
        let result = f(frame, locked);
        frame.refresh();
        (result, frame.app.take_wants())
    })?;
    wants.into_iter().for_each(fulfil);
    Some(result)
}

/// Locks now, or as soon as the event being handled is done.
fn lock(hwnd: HWND) {
    LOCK.store(true, Ordering::Relaxed);
    let done = follow(|_, _| ()).is_some();
    // SAFETY: a window of this thread, and no pointers.
    unsafe {
        if done {
            // At once: nothing is drawn while the computer sleeps.
            let _ = UpdateWindow(hwnd);
        } else {
            let _ = PostMessageW(Some(hwnd), ARRIVED, WPARAM(0), LPARAM(0));
        }
    }
}

impl Frame {
    fn pixels(&self) -> (i32, i32) {
        let mut r = RECT::default();
        // SAFETY: `r` outlives the call.
        let _ = unsafe { GetClientRect(self.hwnd, &mut r) };
        (r.right.max(1), r.bottom.max(1))
    }

    fn bounds(&self) -> Rect {
        let (w, h) = self.pixels();
        Rect::new(0.0, 0.0, w as f32 / self.scale, h as f32 / self.scale)
    }

    /// Sends jobs off, places everything anew and has it drawn.
    fn refresh(&mut self) {
        for (epoch, job) in self.app.take_jobs() {
            self.lanes.send(epoch, job);
        }
        let bounds = self.bounds();
        self.view.place(&mut self.app, bounds, &self.renderer);
        self.place_edit();
        // SAFETY: a window of this thread.
        let _ = unsafe { InvalidateRect(Some(self.hwnd), None, false) };
    }

    fn edit_of(&self, slot: Slot) -> Edit {
        let lines = self.app.inputs.get(&slot).map(|i| i.kind) == Some(Kind::Lines);
        if lines { self.notes } else { self.line }
    }

    fn hint(&self, slot: Slot) -> &str {
        match (&self.app.menu, self.app.inputs.get(&slot)) {
            (Some(menu), _) => menu.hint,
            (None, Some(input)) => &input.hint,
            _ => "",
        }
    }

    /// Puts an edit control where the user types, with the text there.
    fn place_edit(&mut self) {
        let place = self.view.edit_rect(&self.app);
        let slot = place.map(|(slot, _)| slot);
        let edit = slot.map(|slot| self.edit_of(slot));
        let text = |slot| match slot {
            // The menu keeps no text of its own.
            Slot::Menu => "",
            slot => self.app.typed(slot),
        };
        if let (Some((slot, rect)), Some(edit)) = (place, edit) {
            let new = self.shown != Some(slot);
            if new {
                edit.wipe();
            }
            if new || slot != Slot::Menu && !same(&edit.text(), text(slot)) {
                edit.set(text(slot));
            }
            if new {
                let hint = self.hint(slot);
                STYLE.with(|s| {
                    if let Some(style) = s.borrow().as_ref() {
                        style.apply(edit.0, hint);
                    }
                });
                match edit == self.notes {
                    true => edit.caret_last(),
                    false => edit.select_all(),
                }
            }
            edit.place(rect, self.scale);
        }
        let wanted = edit.map_or(self.hwnd, |e| e.0);
        let ours = [self.hwnd, self.line.0, self.notes.0];
        // SAFETY: windows of this thread.
        unsafe {
            let at = GetFocus();
            if at != wanted && ours.contains(&at) {
                let _ = SetFocus(Some(wanted));
            }
        }
        for other in [self.line, self.notes] {
            // SAFETY: a window of this thread.
            let visible = unsafe { IsWindowVisible(other.0) }.as_bool();
            if edit != Some(other) && (visible || self.shown != slot) {
                other.hide();
            }
        }
        self.shown = slot;
    }

    /// The text of the edit control was changed.
    fn edited(&mut self) {
        let Some(slot) = self.shown.filter(|s| self.app.editing() == Some(*s)) else {
            return;
        };
        let text = self.edit_of(slot).text();
        if slot == Slot::Menu || !same(&text, self.app.typed(slot)) {
            self.app.edited(&text);
        }
    }

    /// Takes the colours and sizes of the system.
    fn restyle(&mut self) {
        self.theme = theme();
        let style = self
            .renderer
            .edit_style(&self.theme, self.scale, Font::Body);
        for edit in [self.line, self.notes] {
            let shown = self.shown.filter(|slot| self.edit_of(*slot) == edit);
            style.apply(edit.0, shown.map_or("", |slot| self.hint(slot)));
        }
        // The controls have the new font by now, so the old one can go.
        STYLE.with(|s| *s.borrow_mut() = Some(style));
        self.app.list.wheel = wheel_step();
        if let Some(time) = notification_time() {
            self.app.toast.set_stay(time, time.saturating_mul(2));
        }
        let dark = BOOL::from(self.theme == DARK);
        // SAFETY: one value of the stated size. Older versions of Windows do
        // not know it.
        let _ = unsafe {
            let size = size_of::<BOOL>() as u32;
            let at = (&raw const dark).cast();
            DwmSetWindowAttribute(self.hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, at, size)
        };
    }

    fn paint(&mut self) -> Result<()> {
        let lost = |e: &Error| e.code() == D2DERR_RECREATE_TARGET;
        let painted = draw_again(|| self.draw(), lost);
        // A lost device is to be expected, and a later frame mends it.
        if let Err(e) = &painted
            && e.code() != D2DERR_RECREATE_TARGET
        {
            fast_log::error("Draw", e.code().0);
        }
        painted
    }

    fn draw(&mut self) -> Result<()> {
        let (w, h) = self.pixels();
        let size = D2D_SIZE_U {
            width: w as u32,
            height: h as u32,
        };
        let target = match &self.target {
            Some(target) => target.clone(),
            None => {
                let window = D2D1_HWND_RENDER_TARGET_PROPERTIES {
                    hwnd: self.hwnd,
                    pixelSize: size,
                    ..Default::default()
                };
                // SAFETY: the window is alive and the structures outlive the
                // call.
                let target = unsafe {
                    self.d2d
                        .CreateHwndRenderTarget(&Default::default(), &window)?
                };
                self.target.insert(target).clone()
            }
        };
        let mut p = Painter::new(self.theme, self.scale, &self.renderer);
        let bounds = self.bounds();
        self.view.paint(&mut self.app, &mut p, bounds);
        let shapes = p.finish();
        // SAFETY: drawing is between BeginDraw and EndDraw.
        unsafe {
            target.SetDpi(96.0 * self.scale, 96.0 * self.scale);
            let _ = target.Resize(&size);
            target.BeginDraw();
            let drawn = self.renderer.draw(&target, &shapes);
            // If this fails, the next frame makes a new target.
            let ended = target.EndDraw(None, None);
            if ended.is_err() {
                self.target = None;
            }
            // A lost device goes before what it caused.
            ended.and(drawn)
        }
    }

    /// Tells the app what was copied in an edit control. True if there was
    /// something.
    fn by_hand(&mut self) -> bool {
        if self.app.session.is_none() {
            // Just locked: clearing the clipboard takes it from there.
            return false;
        }
        let (copied, failed) = edit::take_copied();
        let news = copied.is_some() || failed;
        if copied.is_some() {
            (self.copied, self.clearing) = (copied, None);
            self.app.copied_by_hand();
        }
        if failed {
            self.app.say(crate::words::NO_COPY);
        }
        news
    }

    /// True if there is something new to show.
    fn tick(&mut self) -> bool {
        // First of all, or the time of the copy before would end this one's.
        let mut news = self.by_hand();
        news |= self.app.tick();
        if let Some(until) = self.clearing {
            self.clearing = None;
            news |= self.clear(until);
        }
        news
    }

    /// Takes a copied password off the clipboard, or tries again on the next
    /// tick. True if it is given up.
    fn clear(&mut self, until: u64) -> bool {
        // What was copied last is what may be there.
        if let (Some(copied), _) = edit::take_copied() {
            self.copied = Some(copied);
        }
        let Some(copied) = &self.copied else {
            return false;
        };
        if clear(raw(self.hwnd), copied).is_ok() {
            self.copied = None;
        } else if vault_win::idle::now() < until {
            self.clearing = Some(until);
        } else {
            self.copied = None;
            self.app.clipboard_failed(true);
            return true;
        }
        false
    }

    /// The same when there will be no other tick: waits a little if another
    /// program is using the clipboard.
    fn clear_at_last(&mut self) {
        let until = vault_win::idle::now() + 1000;
        loop {
            self.clear(until);
            if self.clearing.take().is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// One UTF-16 unit typed into the window itself, so into a secret box.
    fn unit(&mut self, unit: u16) {
        if (0xd800..0xdc00).contains(&unit) {
            self.high = Some(unit);
            return;
        }
        let units = self.high.take().into_iter().chain([unit]);
        for c in char::decode_utf16(units).flatten() {
            self.app.letter(c);
        }
    }

    /// A key pressed anywhere in the window. True if it was used, and then
    /// neither the edit control nor `WM_CHAR` hears of it.
    fn key(&mut self, code: u16, again: bool) -> bool {
        // SAFETY: no pointers.
        let down = |key: VIRTUAL_KEY| unsafe { GetKeyState(i32::from(key.0)) } < 0;
        // Ctrl and Alt together write characters on some keyboards.
        let (ctrl, shift) = (down(VK_CONTROL) && !down(VK_MENU), down(VK_SHIFT));
        let edit = self.shown.map(|slot| self.edit_of(slot));
        let secret = self.app.secret_slot().is_some();
        let key = VIRTUAL_KEY(code);
        if secret && (ctrl && key == VK_V || shift && key == VK_INSERT) {
            if !again {
                if let Some(text) = asks::pasted(self.hwnd) {
                    self.app.paste(&text);
                } else {
                    self.app.say("無法貼上，請確認剪貼簿有文字再試一次");
                }
            }
            return true;
        }
        if ctrl {
            if let (VK_A, Some(edit)) = (key, edit) {
                edit.select_all();
                return true;
            }
            let letter = u8::try_from(code).ok().filter(u8::is_ascii_uppercase);
            if again && letter.is_some() {
                return true;
            }
            return letter.is_some_and(|l| self.app.chord(char::from(l), shift));
        }
        let Some(key) = key_of(key) else {
            return false;
        };
        let moves = matches!(key, Key::Up | Key::Down | Key::PageUp | Key::PageDown);
        let for_us = matches!(key, Key::Tab | Key::Escape)
            || match (edit, self.shown) {
                (Some(edit), _) if edit == self.notes => false,
                (Some(_), Some(Slot::Search | Slot::Menu)) => moves || key == Key::Enter,
                (Some(_), _) => key == Key::Enter,
                (None, _) if secret => key != Key::Space && !matches!(key, Key::Home | Key::End),
                _ => true,
            };
        // Held down, these would press a button many times.
        let repeats = again && matches!(key, Key::Enter | Key::Space);
        if for_us && !repeats {
            self.app.key(key, shift);
        }
        for_us
    }
}

fn key_of(key: VIRTUAL_KEY) -> Option<Key> {
    Some(match key {
        VK_UP => Key::Up,
        VK_DOWN => Key::Down,
        VK_HOME => Key::Home,
        VK_END => Key::End,
        VK_PRIOR => Key::PageUp,
        VK_NEXT => Key::PageDown,
        VK_RETURN => Key::Enter,
        VK_TAB => Key::Tab,
        VK_SPACE => Key::Space,
        VK_ESCAPE => Key::Escape,
        _ => return None,
    })
}

/// Does what the app asked for. The state is not borrowed.
fn fulfil(want: Want) {
    let Some(hwnd) = with(|f| f.hwnd) else {
        return;
    };
    match want {
        Want::Copy(text) => match copy(raw(hwnd), &text) {
            Ok(copied) => {
                with(|f| (f.copied, f.clearing) = (Some(copied), None));
            }
            Err(_) => {
                update(|f| f.app.clipboard_failed(false));
            }
        },
        Want::ClearCopy => {
            with(|f| f.clear(vault_win::idle::now() + CLEARING));
        }
        Want::Browse(what) => {
            let answer = asks::open(hwnd, what);
            update(|f| match answer {
                Ok(Some(path)) => f.app.picked(what, path),
                Ok(None) => {}
                Err(_) => f.app.say(NO_DIALOG),
            });
        }
        Want::SaveFile(entry, name) => {
            let answer = asks::save(hwnd, &name);
            update(|f| match answer {
                Ok(Some(path)) => f.app.save_attachment(&entry, &name, path),
                Ok(None) => {}
                Err(_) => f.app.say(NO_DIALOG),
            });
        }
        Want::OpenUrl(url) => {
            if !asks::browse(hwnd, &url) {
                update(|f| f.app.say("瀏覽器沒有開啟"));
            }
        }
        Want::Print => {
            let Some(printer) = asks::printer(hwnd) else {
                return;
            };
            update(|f| {
                if let Some((about, code)) = f.app.paper() {
                    f.lanes.print(Paper {
                        printer,
                        about,
                        code,
                    });
                }
            });
        }
        Want::Wipe => {
            with(|f| {
                f.line.wipe();
                f.notes.wipe();
                f.high = None;
                f.renderer.clear_cache();
            });
        }
        Want::Quit => {
            // SAFETY: a window of this thread.
            let _ = unsafe { DestroyWindow(hwnd) };
        }
    }
}

/// The session ends in a moment: lock, and wait for the draft to be written.
fn last_words() {
    let start = vault_win::idle::now();
    let mut wants = with(|f| {
        f.app.begin(now());
        f.app.quit();
        for (epoch, job) in f.app.take_jobs() {
            f.lanes.send(epoch, job);
        }
        f.app.take_wants()
    })
    .unwrap_or_default();
    while !wants.iter().any(|w| matches!(w, Want::Quit)) {
        let left = LAST.saturating_sub(Duration::from_millis(vault_win::idle::now() - start));
        let more = with(|f| {
            let (epoch, done) = f.lanes.answers.recv_timeout(left).ok()?;
            f.app.done(epoch, done);
            for (epoch, job) in f.app.take_jobs() {
                f.lanes.send(epoch, job);
            }
            // A last change that was not saved is something to see.
            f.app.is_quitting().then(|| f.app.take_wants())
        });
        let Some(more) = more.flatten() else {
            break;
        };
        wants.extend(more);
    }
    with(|f| {
        f.line.wipe();
        f.notes.wipe();
        f.clear_at_last();
    });
}

extern "system" fn procedure(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let mouse = |make: fn(f32, f32) -> Event| {
        update(|f| {
            let part = |shift: u32| f32::from((lparam.0 >> shift) as u16 as i16) / f.scale;
            let event = make(part(0), part(16));
            f.view.mouse(&mut f.app, &event);
        });
    };
    match msg {
        WM_PAINT => {
            // In any case, or Windows would ask for it without end.
            // SAFETY: a window of this thread.
            let _ = unsafe { ValidateRect(Some(hwnd), None) };
            if !matches!(with(Frame::paint), Some(Ok(()))) {
                AGAIN.store(true, Ordering::Relaxed);
            }
            return LRESULT(0);
        }
        WM_ERASEBKGND => return LRESULT(1),
        WM_SIZE | WM_SETFOCUS => {
            with(Frame::refresh);
        }
        WM_GETMINMAXINFO if lparam.0 != 0 => {
            // SAFETY: with this message the parameter points to the structure.
            unsafe {
                let info = &mut *(lparam.0 as *mut MINMAXINFO);
                let scale = GetDpiForWindow(hwnd) as i32;
                info.ptMinTrackSize = POINT {
                    x: 760 * scale / 96,
                    y: 480 * scale / 96,
                };
            }
            return LRESULT(0);
        }
        WM_MOUSEMOVE => {
            let mut track = TRACKMOUSEEVENT {
                cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            // SAFETY: `track` outlives the call.
            let _ = unsafe { TrackMouseEvent(&mut track) };
            mouse(Event::Move);
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            // SAFETY: a window of this thread.
            unsafe {
                SetCapture(hwnd);
                if GetFocus().is_invalid() {
                    let _ = SetFocus(Some(hwnd));
                }
            }
            mouse(match msg {
                WM_LBUTTONDOWN => Event::Down,
                _ => Event::DoubleClick,
            });
        }
        WM_LBUTTONUP => {
            // First, as a click may open a dialog.
            RELEASING.store(true, Ordering::Relaxed);
            // SAFETY: no pointers.
            let _ = unsafe { ReleaseCapture() };
            RELEASING.store(false, Ordering::Relaxed);
            mouse(Event::Up);
        }
        WM_MOUSELEAVE => mouse(|_, _| Event::Leave),
        WM_CAPTURECHANGED if !RELEASING.load(Ordering::Relaxed) => mouse(|_, _| Event::CaptureLost),
        WM_MOUSEWHEEL => {
            let notches = f32::from((wparam.0 >> 16) as u16 as i16) / 120.0;
            update(|f| f.view.mouse(&mut f.app, &Event::Wheel(notches)));
        }
        WM_CHAR => {
            update(|f| f.unit(wparam.0 as u16));
            return LRESULT(0);
        }
        WM_COMMAND if (wparam.0 >> 16) as u32 == EN_CHANGE => {
            update(Frame::edited);
        }
        WM_TIMER => tick(hwnd),
        ARRIVED => {
            if LOCK.load(Ordering::Relaxed) {
                lock(hwnd);
            }
            arrived();
        }
        WM_CTLCOLOREDIT => {
            let brush = STYLE.with(|s| {
                Some(
                    s.try_borrow()
                        .ok()?
                        .as_ref()?
                        .colors(HDC(wparam.0 as *mut _)),
                )
            });
            if let Some(brush) = brush {
                return LRESULT(brush.0 as isize);
            }
        }
        WM_DPICHANGED if lparam.0 != 0 && wparam.0 & 0xffff != 0 => {
            // SAFETY: with this message the parameter points to the suggested
            // rectangle.
            let r = unsafe { *(lparam.0 as *const RECT) };
            with(|f| {
                f.scale = f32::from(wparam.0 as u16) / 96.0;
                f.restyle();
            });
            let (w, h) = (r.right - r.left, r.bottom - r.top);
            // SAFETY: a window of this thread, and no borrow is held.
            let _ = unsafe { SetWindowPos(hwnd, None, r.left, r.top, w, h, SWP_NOZORDER) };
            with(Frame::refresh);
            return LRESULT(0);
        }
        WM_SYSCOLORCHANGE | WM_SETTINGCHANGE | WM_THEMECHANGED => {
            with(|f| {
                f.restyle();
                f.refresh();
            });
        }
        WM_WTSSESSION_CHANGE
            if matches!(
                wparam.0 as u32,
                WTS_SESSION_LOCK
                    | WTS_CONSOLE_DISCONNECT
                    | WTS_REMOTE_DISCONNECT
                    | WTS_SESSION_LOGOFF
            ) =>
        {
            lock(hwnd);
        }
        WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMSUSPEND => {
            lock(hwnd);
            // One that came just before may hold a key. The memory would keep it
            // through the sleep.
            arrived();
        }
        WM_POWERBROADCAST if wparam.0 as u32 == PBT_POWERSETTINGCHANGE && lparam.0 != 0 => {
            // SAFETY: with this message the parameter points to the setting,
            // and this one is a number of four bytes that starts with the
            // only one in use.
            let off = unsafe {
                let setting = &*(lparam.0 as *const POWERBROADCAST_SETTING);
                setting.PowerSetting == GUID_CONSOLE_DISPLAY_STATE
                    && setting.DataLength >= 4
                    && setting.Data[0] == 0
            };
            if off {
                lock(hwnd);
            }
        }
        WM_ENDSESSION if wparam.0 != 0 => {
            last_words();
            fast_log::end();
        }
        WM_CLOSE => {
            follow(|f, _| f.app.quit());
            return LRESULT(0);
        }
        WM_DESTROY => {
            with(Frame::clear_at_last);
            // SAFETY: a window of this thread.
            unsafe {
                let _ = WTSUnRegisterSessionNotification(hwnd);
                PostQuitMessage(0);
            }
            return LRESULT(0);
        }
        _ => {}
    }
    // SAFETY: the arguments are the ones received.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Hands on what the lanes have done.
fn arrived() {
    while let Some(answer) = with(|f| f.lanes.answers.try_recv().ok()).flatten() {
        follow(|f, _| f.app.done(answer.0, answer.1));
    }
}

/// Once a second. Draws only if there is something new.
fn tick(hwnd: HWND) {
    if AGAIN.swap(false, Ordering::Relaxed) {
        // SAFETY: a window of this thread.
        let _ = unsafe { InvalidateRect(Some(hwnd), None, false) };
    }
    let still =
        |f: &mut Frame| f.app.session.is_none() && f.clearing.is_none() && f.app.settled_down();
    if with(still) == Some(true) && !LOCK.load(Ordering::Relaxed) {
        return;
    }
    let due = with(|f| {
        let locked = f.app.begin(now());
        locked || LOCK.load(Ordering::Relaxed) || f.tick() || f.app.is_waiting()
    });
    if due == Some(true) {
        follow(|_, _| ());
    }
}

/// Hands on one message, keys of the window first.
pub fn dispatch(message: &MSG) {
    if message.message == WM_KEYDOWN {
        let again = message.lParam.0 & (1 << 30) != 0;
        // While an input method composes, the code is not one of ours. A key
        // that comes when it is time to lock is not for what comes after.
        let used = follow(|f, locked| locked || f.key(message.wParam.0 as u16, again));
        if used == Some(true) {
            return;
        }
    }
    // SAFETY: the message outlives the calls.
    unsafe {
        let _ = TranslateMessage(message);
        DispatchMessageW(message);
    }
}

/// See build.rs.
const ICON: PCWSTR = PCWSTR(std::ptr::without_provenance(1));

/// Makes the window, not yet shown, for the vault in a folder.
pub fn create(root: PathBuf) -> Result<HWND> {
    // SAFETY: plain window setup; every text is static, and the window
    // procedure has the right signature.
    let (hwnd, instance) = unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let instance = HINSTANCE::from(GetModuleHandleW(None)?);
        let class = WNDCLASSW {
            style: CS_DBLCLKS,
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hIcon: LoadIconW(Some(instance), ICON)?,
            lpszClassName: CLASS,
            ..Default::default()
        };
        RegisterClassW(&class);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            CLASS,
            w!("FastVault"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            None,
            None,
            Some(instance),
            None,
        )?;
        // Secrets are typed into the window itself, without input methods,
        // which may keep what goes through them.
        ImmAssociateContext(hwnd, HIMC::default());
        // Keep the idle timers active even on a system missing an event source.
        let session = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
        let suspend =
            RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE);
        let display = RegisterPowerSettingNotification(
            HANDLE(hwnd.0),
            &GUID_CONSOLE_DISPLAY_STATE,
            DEVICE_NOTIFY_WINDOW_HANDLE,
        );
        if session.is_err() || suspend.is_err() || display.is_err() {
            fast_log::error("Window", "LockEvents");
            super::expose();
        }
        // Windows 10 before 2004 knows only the older kind, which leaves a
        // black window in pictures.
        if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE).is_err()
            && SetWindowDisplayAffinity(hwnd, WDA_MONITOR).is_err()
        {
            super::expose();
        }
        (hwnd, instance)
    };
    // The threads use it until the program ends.
    let disk: &'static WinDisk = Box::leak(Box::new(WinDisk::new(root.clone())));
    let settings = Settings::load(disk, &root);
    let layout = Layout {
        root,
        second: settings.second.clone(),
    };
    let memory = memory();
    // SAFETY: a window of this thread.
    let scale = unsafe { GetDpiForWindow(hwnd) } as f32 / 96.0;
    let mut frame = Frame {
        hwnd,
        app: App::new(settings, layout.clone(), memory),
        view: View::default(),
        lanes: Lanes::new(hwnd, ARRIVED, disk, layout, memory),
        renderer: Renderer::new()?,
        // SAFETY: no pointers.
        d2d: unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)? },
        target: None,
        theme: theme(),
        scale,
        line: Edit::new(hwnd, instance, false)?,
        notes: Edit::new(hwnd, instance, true)?,
        shown: None,
        copied: None,
        clearing: None,
        high: None,
    };
    frame.restyle();
    FRAME.with(|f| *f.borrow_mut() = Some(frame));
    // In the middle, and never larger than the screen has room for.
    let px = |v: f32| (v * scale) as i32;
    let (mut w, mut h) = (px(1080.0), px(720.0));
    let (mut x, mut y) = (0, 0);
    let mut flags = SWP_NOMOVE | SWP_NOZORDER;
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: a window of this thread, and no borrow is held.
    unsafe {
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if GetMonitorInfoW(monitor, &mut info).as_bool() {
            let room = info.rcWork;
            w = w.min(room.right - room.left);
            h = h.min(room.bottom - room.top);
            x = (room.left + room.right - w) / 2;
            y = (room.top + room.bottom - h) / 2;
            flags = SWP_NOZORDER;
        }
        SetWindowPos(hwnd, None, x, y, w, h, flags)?;
        // Without it, nothing would lock by itself.
        if SetTimer(Some(hwnd), TIMER, 1000, None) == 0 {
            return Err(Error::from_thread());
        }
    }
    follow(|_, _| ());
    Ok(hwnd)
}

/// Lets go of the state once the window has gone.
pub fn end() {
    FRAME.with(|f| f.borrow_mut().take());
    STYLE.with(|s| s.borrow_mut().take());
}

/// Looks at the state, for tests.
pub fn look<T>(f: impl FnOnce(&App) -> T) -> Option<T> {
    with(|frame| f(&frame.app))
}
