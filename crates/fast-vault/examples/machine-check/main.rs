//! Checks on a real computer, run against the released FastVault.exe from the
//! outside: it is not changed and has no door for tests. All data is made up.
//! See docs/machine-check.md.

#[cfg(any(windows, test))]
mod checks;
#[cfg(windows)]
mod clipboard;
#[cfg(windows)]
mod driver;
#[cfg(windows)]
mod lock;
#[cfg(windows)]
mod memory;
#[cfg(any(windows, test))]
mod observations;
#[cfg(windows)]
mod power;
#[cfg(windows)]
mod report;
#[cfg(windows)]
mod second;
#[cfg(windows)]
mod start;

#[cfg(windows)]
const USAGE: &str = "usage: machine-check <check> [--exe FastVault.exe] [--out folder] [--sabotage] [--as-is]
  memory
  clipboard
  lock screen|disconnect|idle
  second --dir folder [--detach command --attach command]
  start all|prepare|run|clean
  power init|install|loop|status|remove [--dir folder] [--ack-dir folder] [--target n] [--seconds n]";

#[cfg(windows)]
fn main() {
    std::process::exit(run().unwrap_or_else(|e| {
        println!("未驗證：{e}");
        report::UNVERIFIED
    }));
}

#[cfg(windows)]
fn run() -> Result<i32, String> {
    let args = driver::Args::parse(std::env::args().skip(1))?;
    let word = |n: usize| args.words.get(n).map(String::as_str);
    driver::clean_up_on_the_way_out();
    let done = match word(0) {
        Some("memory") => memory::run(&args),
        Some("clipboard") => clipboard::run(&args),
        Some("lock") => lock::run(&args, word(1).unwrap_or("")),
        Some("second") => second::run(&args),
        Some("start") => start::run(&args, word(1).unwrap_or("")),
        Some("power") => power::run(&args, word(1).unwrap_or("")),
        _ => Err(USAGE.to_owned()),
    };
    driver::clean_up();
    done
}

#[cfg(not(windows))]
fn main() {
    eprintln!("The checks of a computer run on Windows only.");
    std::process::exit(2);
}
