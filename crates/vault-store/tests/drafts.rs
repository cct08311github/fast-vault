mod common;

use common::*;

#[test]
fn draft_is_stored_listed_read_and_removed() {
    let d = disk();
    let s = store(&d);
    assert_eq!(s.drafts().unwrap(), Vec::<String>::new());
    let name = s.store_draft(b"draft".to_vec()).ok().unwrap();
    assert_eq!(s.drafts().unwrap(), std::slice::from_ref(&name));
    assert_eq!(s.read_draft(&name).unwrap(), b"draft");
    s.remove_draft(&name).unwrap();
    assert_eq!(s.drafts().unwrap(), Vec::<String>::new());
    assert!(s.read_draft("../state").is_err());
}

#[test]
fn a_failed_write_returns_the_bytes() {
    let d = disk();
    let s = store(&d);
    d.set_full(true);
    let Err(failed) = s.store_draft(b"draft".to_vec()) else {
        panic!("written to a full disk");
    };
    assert_eq!(failed.bytes, b"draft");
    assert_eq!(s.drafts().unwrap(), Vec::<String>::new());
    d.set_full(false);
    assert!(s.store_draft(failed.bytes).is_ok());
}

#[test]
fn an_interrupted_draft_does_not_stay_for_ever() {
    let d = disk();
    let s = store(&d);
    let name = s.store_draft(b"draft".to_vec()).ok().unwrap();
    let left = s.layout.drafts().join(format!("{name}.partial"));
    d.put(&left, b"half");
    assert!(s.store_draft(b"another".to_vec()).is_ok());
    assert_eq!(d.get(&left), None);
    assert_eq!(s.drafts().unwrap().len(), 2);
}
