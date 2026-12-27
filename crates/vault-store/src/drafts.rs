//! Unfinished edits kept as separate encrypted files. Nothing here removes a
//! draft unless asked to.

use std::path::PathBuf;

use crate::backup::PARTIAL;
use crate::{Error, Files, MAX_FILE, names};

/// The bytes come back so that the caller can try again later.
pub struct DraftNotWritten {
    pub error: Error,
    pub bytes: Vec<u8>,
}

impl Files<'_> {
    pub fn store_draft(&self, bytes: Vec<u8>) -> Result<String, DraftNotWritten> {
        let written = (|| {
            if bytes.len() as u64 > MAX_FILE {
                return Err(Error::TooLarge);
            }
            let dir = self.layout.drafts();
            self.disk.create_dir(&dir)?;
            // One draft is written at a time, so these were interrupted.
            for item in self.list(&dir)? {
                if item.name.strip_suffix(PARTIAL).is_some_and(names::is_draft) {
                    let _ = self.disk.remove(&dir.join(item.name));
                }
            }
            let name = format!("{}.kdbx", names::random()?);
            let path = dir.join(&name);
            let tmp = dir.join(format!("{name}{PARTIAL}"));
            self.write_verified(&tmp, &path, &bytes)?;
            Ok(name)
        })();
        written.map_err(|error| DraftNotWritten { error, bytes })
    }

    pub fn drafts(&self) -> Result<Vec<String>, Error> {
        let mut found: Vec<String> = self
            .list(&self.layout.drafts())?
            .into_iter()
            .filter(|i| !i.is_dir && names::is_draft(&i.name))
            .map(|i| i.name)
            .collect();
        found.sort();
        Ok(found)
    }

    fn draft(&self, name: &str) -> Result<PathBuf, Error> {
        if !names::is_draft(name) {
            return Err(Error::Missing);
        }
        Ok(self.layout.drafts().join(name))
    }

    pub fn read_draft(&self, name: &str) -> Result<Vec<u8>, Error> {
        Ok(self.read(&self.draft(name)?)?)
    }

    pub fn remove_draft(&self, name: &str) -> Result<(), Error> {
        Ok(self.disk.remove(&self.draft(name)?)?)
    }
}
