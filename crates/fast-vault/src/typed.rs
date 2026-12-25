//! What is being typed, in a place of fixed size, so that growing never
//! leaves a copy behind.

use zeroize::{Zeroize, Zeroizing};

/// In bytes. Longer than any password and any note worth typing.
const SECRET: usize = 4 << 10;
const NOTE: usize = 256 << 10;

pub struct Typed {
    text: Zeroizing<String>,
    limit: usize,
}

impl Typed {
    pub fn secret() -> Self {
        Self::of(SECRET)
    }

    pub fn note() -> Self {
        // Room is taken only when there is something to hold.
        Self {
            text: Zeroizing::new(String::new()),
            limit: NOTE,
        }
    }

    fn of(limit: usize) -> Self {
        Self {
            text: Zeroizing::new(String::with_capacity(limit)),
            limit,
        }
    }

    /// Takes the place of what was there. An existing value may be longer
    /// than what can be typed.
    pub fn set(&mut self, text: &str) {
        self.text.zeroize();
        if text.len() > self.text.capacity() {
            self.text = Zeroizing::new(String::with_capacity(text.len()));
        }
        self.text.push_str(text);
    }

    /// Adds at the end; false if it does not fit, and then nothing is added.
    pub fn push(&mut self, text: &str) -> bool {
        let long = self.text.len().saturating_add(text.len());
        if long > self.limit {
            return false;
        }
        if long > self.text.capacity() {
            let mut more = Zeroizing::new(String::with_capacity(long.next_power_of_two()));
            more.push_str(&self.text);
            self.text = more;
        }
        self.text.push_str(text);
        true
    }

    pub fn pop(&mut self) {
        self.text.pop();
    }

    pub fn clear(&mut self) {
        self.text.zeroize();
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn limit(&self) -> usize {
        self.limit
    }
}

impl std::ops::Deref for Typed {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_never_moves_while_it_is_typed() {
        let mut t = Typed::secret();
        let place = t.as_ptr();
        while t.push("ab密") {}
        assert_eq!(t.len(), SECRET - SECRET % 5);
        t.pop();
        assert!(t.ends_with("ab"));
        t.clear();
        assert!(t.is_empty());
        t.set("x");
        assert_eq!((&*t, t.as_ptr()), ("x", place));
    }

    #[test]
    fn a_longer_value_is_kept_whole() {
        let mut t = Typed::secret();
        let long = "x".repeat(SECRET * 2);
        t.set(&long);
        assert_eq!(&*t, long);
        assert!(!t.push("y"));
        t.pop();
        assert_eq!(t.len(), SECRET * 2 - 1);
    }
}
