//! When to lock without being asked (design 6.1).

/// Limits in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Without keyboard or mouse on the whole computer.
    idle: u64,
    /// Without use of the vault window.
    unused: u64,
}

const MINUTE: u64 = 60_000;
/// The program looks every five seconds. After a gap this long the computer
/// slept or stood still.
const GAP: u64 = 30_000;

impl Limits {
    /// In minutes. Locking cannot be turned off, only moved within bounds.
    pub fn new(idle: u64, unused: u64) -> Self {
        Self {
            idle: idle.clamp(1, 30) * MINUTE,
            unused: unused.clamp(5, 60) * MINUTE,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(5, 15)
    }
}

/// Fed with a clock that counts through sleep and ignores changes of the time
/// of day.
pub struct Watch {
    limits: Limits,
    seen: u64,
    used: u64,
}

impl Watch {
    /// Started when the vault is unlocked.
    pub fn new(limits: Limits, now: u64) -> Self {
        Self {
            limits,
            seen: now,
            used: now,
        }
    }

    /// Whether the vault must be locked. To be asked every five seconds and
    /// before showing, copying, saving or supplying anything. `without_input`
    /// is `None` if the system does not say.
    pub fn must_lock(&mut self, now: u64, without_input: Option<u64>) -> bool {
        // A clock that runs backwards is not to be trusted either.
        let since = |then: u64| now.checked_sub(then);
        let locked = since(self.seen).is_none_or(|gap| gap > GAP)
            || since(self.used).is_none_or(|unused| unused >= self.limits.unused)
            || without_input.is_none_or(|idle| idle >= self.limits.idle);
        // Once due, it stays due: the key that woke the computer must not
        // undo it.
        if !locked {
            self.seen = now;
        } else {
            self.seen = u64::MAX;
        }
        locked
    }

    /// The user did something in the vault window. Supplying a password to
    /// another program does not count. Ask [`Watch::must_lock`] first.
    pub fn used(&mut self, now: u64) {
        self.used = now;
    }

    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1000;

    #[test]
    fn it_locks_when_nobody_is_there() {
        let mut w = Watch::new(Limits::default(), 0);
        let mut now = 0;
        // Someone types, but not in the vault.
        while now < 15 * MINUTE - 5 * S {
            now += 5 * S;
            assert!(!w.must_lock(now, Some(0)), "{now}");
        }
        assert!(w.must_lock(now + 5 * S, Some(0)));

        let mut w = Watch::new(Limits::default(), 0);
        assert!(!w.must_lock(5 * S, Some(5 * MINUTE - 1)));
        assert!(w.must_lock(6 * S, Some(5 * MINUTE)));
        assert!(Watch::new(Limits::default(), 0).must_lock(S, None));
    }

    #[test]
    fn waking_up_does_not_keep_it_open() {
        let mut w = Watch::new(Limits::default(), 0);
        assert!(!w.must_lock(5 * S, Some(0)));
        // Two minutes of sleep, and a key pressed just now.
        assert!(w.must_lock(125 * S, Some(0)));
        w.used(125 * S);
        assert!(w.must_lock(126 * S, Some(0)));
        // A clock that jumps back.
        let mut w = Watch::new(Limits::default(), 60 * S);
        assert!(w.must_lock(59 * S, Some(0)));
    }

    #[test]
    fn using_the_window_keeps_it_open_within_the_limits() {
        let mut w = Watch::new(Limits::new(0, 1000), 0);
        assert_eq!(
            w.limits,
            Limits {
                idle: MINUTE,
                unused: 60 * MINUTE
            }
        );
        w.set_limits(Limits::new(30, 5));
        let mut now = 0;
        for _ in 0..500 {
            now += 5 * S;
            assert!(!w.must_lock(now, Some(0)));
            w.used(now);
        }
    }
}
