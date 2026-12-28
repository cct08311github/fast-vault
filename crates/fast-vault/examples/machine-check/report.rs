//! What a check found: printed, kept as JSON, and told by the exit code.

use std::path::Path;

pub const UNVERIFIED: i32 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    /// Could not be told here, which is not the same as passed.
    Unverified,
}

impl Outcome {
    pub fn of(passed: bool) -> Self {
        if passed { Self::Pass } else { Self::Fail }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Unverified => "未驗證",
        }
    }
}

/// Nothing put in here may hold a secret, a path or a name of this computer.
pub struct Report {
    name: String,
    facts: Vec<(String, String)>,
    checks: Vec<(Outcome, String, String)>,
}

impl Report {
    pub fn new(name: &str) -> Self {
        println!("== {name}");
        Self {
            name: name.into(),
            facts: Vec::new(),
            checks: Vec::new(),
        }
    }

    pub fn fact(&mut self, name: &str, value: impl ToString) {
        let value = value.to_string();
        println!("     {name}：{value}");
        self.facts.push((name.into(), value));
    }

    pub fn check(&mut self, outcome: Outcome, name: &str, detail: impl ToString) {
        let detail = detail.to_string();
        println!("{:<6} {name}　{detail}", outcome.word());
        self.checks.push((outcome, name.into(), detail));
    }

    fn overall(&self) -> Outcome {
        let any = |o| self.checks.iter().any(|c| c.0 == o);
        match () {
            () if any(Outcome::Fail) => Outcome::Fail,
            () if any(Outcome::Unverified) || self.checks.is_empty() => Outcome::Unverified,
            () => Outcome::Pass,
        }
    }

    /// Writes the file and gives the exit code.
    pub fn finish(self, folder: &Path) -> Result<i32, String> {
        let overall = self.overall();
        let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
        let facts: Vec<String> = self
            .facts
            .iter()
            .map(|(n, v)| format!("    {}: {}", quoted(n), quoted(v)))
            .collect();
        let checks: Vec<String> = self
            .checks
            .iter()
            .map(|(o, n, d)| {
                format!(
                    "    {{\"result\": {}, \"check\": {}, \"detail\": {}}}",
                    quoted(o.word()),
                    quoted(n),
                    quoted(d)
                )
            })
            .collect();
        let json = format!(
            "{{\n  \"check\": {},\n  \"time\": {now},\n  \"result\": {},\n  \"facts\": {{\n{}\n  }},\n  \"checks\": [\n{}\n  ]\n}}\n",
            quoted(&self.name),
            quoted(overall.word()),
            facts.join(",\n"),
            checks.join(",\n"),
        );
        let file = format!("{}-{now}.json", self.name.replace(' ', "-"));
        std::fs::create_dir_all(folder)
            .and_then(|()| std::fs::write(folder.join(&file), json))
            .map_err(|e| format!("結果檔寫不進去（{}）", e.kind()))?;
        println!("== {}　{}　（{file}）", self.name, overall.word());
        Ok(match overall {
            Outcome::Pass => 0,
            Outcome::Fail => 1,
            Outcome::Unverified => UNVERIFIED,
        })
    }
}

fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
