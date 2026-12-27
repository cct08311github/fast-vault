//! What was copied in an edit control, until the window gets to it.

/// `C` is what takes it off the clipboard again.
pub struct ByHand<C> {
    copied: Option<C>,
    failed: bool,
}

impl<C> ByHand<C> {
    pub const fn new() -> Self {
        Self {
            copied: None,
            failed: false,
        }
    }

    /// The user copied something, or tried to.
    pub fn tried(&mut self, copied: Option<C>) {
        self.failed = copied.is_none();
        // After a failure the one before is still there, and has to go in time.
        self.copied = copied.or(self.copied.take());
    }

    /// What is on the clipboard now, and whether the last try failed. Both
    /// only once.
    pub fn take(&mut self) -> (Option<C>, bool) {
        (self.copied.take(), std::mem::take(&mut self.failed))
    }
}

impl<C> Default for ByHand<C> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::ByHand;

    #[test]
    fn a_copy_stays_known_and_only_the_last_failure_is_told() {
        let after = |tries: &[Option<u8>]| {
            let mut hand = ByHand::new();
            tries.iter().for_each(|t| hand.tried(*t));
            let found = hand.take();
            assert_eq!(hand.take(), (None, false));
            found
        };
        assert_eq!(after(&[]), (None, false));
        assert_eq!(after(&[Some(1)]), (Some(1), false));
        assert_eq!(after(&[None]), (None, true));
        assert_eq!(after(&[Some(1), None]), (Some(1), true));
        assert_eq!(after(&[None, Some(2)]), (Some(2), false));
        assert_eq!(after(&[Some(1), None, Some(2)]), (Some(2), false));
    }
}
