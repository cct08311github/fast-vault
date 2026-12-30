//! What a lane may use only until the vault is locked.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, TryLockError, Weak};

struct Inner<T> {
    value: Mutex<Option<T>>,
    over: AtomicBool,
}

/// A password or an unlocked vault on its way through a lane. Locking takes
/// it back even while the lane waits for a slow disk, so nothing that may
/// take long belongs inside [`Lent::with`] except deriving a key.
pub struct Lent<T>(Arc<Inner<T>>);

impl<T> Inner<T> {
    fn empty_if_over(&self) {
        if self.over.load(Ordering::SeqCst) {
            let mut value = match self.value.try_lock() {
                Ok(v) => v,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => return,
            };
            *value = None;
        }
    }
}

impl<T> Lent<T> {
    /// Uses it, unless it was taken back. If that happens meanwhile, what
    /// came of it is dropped as well.
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        self.0.empty_if_over();
        let result = {
            let mut value = self.0.value.lock().unwrap_or_else(PoisonError::into_inner);
            value.as_mut().map(f)
        };
        // Taking back does not wait for us, so what it could not do is done
        // here, after the value is free again.
        self.0.empty_if_over();
        result.filter(|_| self.is_wanted())
    }

    /// False once it was taken back.
    pub fn is_wanted(&self) -> bool {
        !self.0.over.load(Ordering::SeqCst)
    }

    /// Ends the loan and keeps the value, unless it was taken back.
    pub fn take(self) -> Option<T> {
        self.0.empty_if_over();
        let mut value = self.0.value.lock().unwrap_or_else(PoisonError::into_inner);
        value.take().filter(|_| self.is_wanted())
    }
}

trait TakeBack: Send {
    fn take_back(&self);
    fn is_over(&self) -> bool;
}

// Only the job owns the value. Its completion releases it without
// waiting for another job to start or for the window to lock.
impl<T: Send> TakeBack for Weak<Inner<T>> {
    fn take_back(&self) {
        if let Some(loan) = self.upgrade() {
            loan.over.store(true, Ordering::SeqCst);
            loan.empty_if_over();
        }
    }

    fn is_over(&self) -> bool {
        self.strong_count() == 0
    }
}

/// All that is lent out.
#[derive(Default)]
pub struct Loans(Vec<Box<dyn TakeBack>>);

impl Loans {
    pub fn lend<T: Send + 'static>(&mut self, value: T) -> Lent<T> {
        self.0.retain(|l| !l.is_over());
        let inner = Arc::new(Inner {
            value: Mutex::new(Some(value)),
            over: AtomicBool::new(false),
        });
        self.0.push(Box::new(Arc::downgrade(&inner)));
        Lent(inner)
    }

    pub fn take_back(&mut self) {
        for loan in self.0.drain(..) {
            loan.take_back();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|l| l.is_over())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    struct Tells(std::sync::mpsc::Sender<()>);

    impl Drop for Tells {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    #[test]
    fn taking_back_a_poisoned_loan_releases_it_without_another_use() {
        let mut loans = Loans::default();
        let (gone, told) = channel();
        let lent = loans.lend(Tells(gone));
        let stopped = std::panic::catch_unwind(|| lent.with::<()>(|_| panic!("test interruption")));
        assert!(stopped.is_err());
        assert!(lent.0.value.is_poisoned());
        loans.take_back();
        assert!(told.try_recv().is_ok());
        assert!(lent.take().is_none());
    }

    #[test]
    fn what_waits_in_a_queue_goes_at_once() {
        let mut loans = Loans::default();
        let (gone, told) = channel();
        let lent = loans.lend(Tells(gone));
        assert!(!loans.is_empty());
        loans.take_back();
        assert!(told.try_recv().is_ok());
        assert!(lent.with(|_| ()).is_none());
        assert!(lent.take().is_none());
    }

    #[test]
    fn what_is_in_use_goes_right_after() {
        let mut loans = Loans::default();
        let (gone, told) = channel();
        let lent = loans.lend(Tells(gone));
        let made = lent.with(|_| {
            loans.take_back();
            assert!(told.try_recv().is_err());
        });
        assert!(made.is_none() && !lent.is_wanted());
        assert!(told.try_recv().is_ok());
    }

    #[test]
    fn the_last_use_releases_the_value_without_waiting_for_lock() {
        let mut loans = Loans::default();
        let (gone, told) = channel();
        let lent = loans.lend(Tells(gone));
        assert_eq!(lent.with(|_| 11), Some(11));
        drop(lent);
        assert!(loans.is_empty());
        assert!(told.try_recv().is_ok());
    }

    #[test]
    fn a_loan_ends_with_its_job() {
        let mut loans = Loans::default();
        let lent = loans.lend(1);
        assert_eq!(lent.take(), Some(1));
        assert!(loans.is_empty());
    }
}
