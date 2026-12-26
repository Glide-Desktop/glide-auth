mod groups;
#[cfg(test)]
pub(crate) mod tests;

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use glide_ipc::keychain::{Draft, Hidden, SyncState, Vault, VaultKind};
use keepass::config::DatabaseVersion;
use keepass::db::Times;
use keepass::{Database, DatabaseKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{folders, records, write};
use crate::provider::{Fault, Provider, Record};
use crate::transfer::ImportError;

use groups::{bin_of, current_folder, find, group_for, place};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(Stamp { modified: meta.modified().ok(), len: meta.len() })
}

struct Open {
    database: Database,
    password: Zeroizing<String>,
    stamp: Option<Stamp>,
    unread: Option<Stamp>,
    records: Vec<Record>,
    folders: Vec<String>,
}

impl Open {
    fn writable(&self) -> bool {
        matches!(self.database.config.version, DatabaseVersion::KDB4(_))
    }

    fn adopt(&mut self, database: Database, stamp: Option<Stamp>) {
        self.records = records(&database);
        self.folders = folders(&database);
        self.database = database;
        self.stamp = stamp;
    }
}

pub struct KeePass {
    id: String,
    name: String,
    path: PathBuf,
    open: Option<Open>,
}

impl std::fmt::Debug for KeePass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeePass").field("id", &self.id).field("open", &self.open.is_some()).finish_non_exhaustive()
    }
}

fn fault(error: ImportError) -> Fault {
    match error {
        ImportError::WrongPassword => Fault::WrongPassword,
        other => Fault::Failed(other.to_string()),
    }
}

fn read(path: &Path, password: &str) -> Result<(Database, Option<Stamp>), Fault> {
    let before = stamp(path);
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|err| Fault::Failed(err.to_string()))?);
    let database = super::open(&bytes, password).map_err(fault)?;
    Ok((database, before))
}

fn replace(path: &Path, bytes: &[u8]) -> Result<(), Fault> {
    let failed = |err: std::io::Error| Fault::Failed(format!("the KeePass file was not saved: {err}"));
    std::fs::metadata(path).map_err(failed)?;
    glide_config::write_atomic(path, bytes, 0o600).map_err(failed)
}

impl KeePass {
    #[must_use]
    pub fn new(registered: Registered) -> Self {
        Self { id: registered.id, name: registered.name, path: registered.path, open: None }
    }

    #[must_use]
    pub fn registered(&self) -> Registered {
        Registered { id: self.id.clone(), name: self.name.clone(), path: self.path.clone() }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn opened(&self) -> Result<&Open, Fault> {
        self.open.as_ref().ok_or(Fault::Locked)
    }

    fn refresh(&mut self) -> Result<(), Fault> {
        let path = self.path.clone();
        let open = self.open.as_mut().ok_or(Fault::Locked)?;
        if stamp(&path) == open.stamp {
            return Ok(());
        }
        let (database, at) = read(&path, &open.password)?;
        open.adopt(database, at);
        Ok(())
    }

    fn change<T>(&mut self, edit: impl FnOnce(&mut Database) -> Result<T, Fault>) -> Result<T, Fault> {
        self.refresh()?;
        let path = self.path.clone();
        let open = self.open.as_mut().ok_or(Fault::Locked)?;
        if !open.writable() {
            return Err(Fault::Failed(
                "this KeePass database is in the KDBX 3 format, which Glide only reads; save it as KDBX 4 in KeePassXC to edit it here".into(),
            ));
        }
        let mut database = open.database.clone();
        let result = edit(&mut database)?;
        let mut bytes = Zeroizing::new(Vec::new());
        database
            .save(&mut *bytes, DatabaseKey::new().with_password(&open.password))
            .map_err(|err| Fault::Failed(format!("the KeePass file was not saved: {err}")))?;
        if stamp(&path) != open.stamp {
            return Err(Fault::Failed("the KeePass file changed on disk while saving; try again".into()));
        }
        replace(&path, &bytes)?;
        open.adopt(database, stamp(&path));
        Ok(result)
    }
}

fn add(database: &mut Database, draft: &Draft) -> Result<String, Fault> {
    let group = group_for(database, &draft.folder);
    let mut parent = database.group_mut(group).ok_or(Fault::NotFound)?;
    let mut entry = parent.add_entry();
    write(&mut entry, draft);
    Ok(entry.id().to_string())
}

impl Provider for KeePass {
    fn vault(&self) -> Vault {
        Vault {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: VaultKind::KeePass,
            account: String::new(),
            server: self.path.display().to_string(),
            exists: self.exists(),
            unlocked: self.open.is_some(),
            sync: SyncState::Local,
            count: self
                .open
                .as_ref()
                .map_or(0, |open| open.records.iter().filter(|record| record.deleted.is_none()).count() as u32),
        }
    }

    fn id(&self) -> &str {
        &self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn exists(&self) -> bool {
        self.path.exists()
    }

    fn unlocked(&self) -> bool {
        self.open.is_some()
    }

    fn unlock(&mut self, password: &Hidden) -> Result<(), Fault> {
        let (database, at) = read(&self.path, password.expose())?;
        let mut open = Open {
            database: Database::new(),
            password: Zeroizing::new(password.expose().to_string()),
            stamp: None,
            unread: None,
            records: Vec::new(),
            folders: Vec::new(),
        };
        open.adopt(database, at);
        self.open = Some(open);
        Ok(())
    }

    fn lock(&mut self) {
        self.open = None;
    }

    fn records(&self) -> Result<&[Record], Fault> {
        Ok(&self.opened()?.records)
    }

    fn folders(&self) -> Result<Vec<String>, Fault> {
        Ok(self.opened()?.folders.clone())
    }

    fn save(&mut self, draft: &Draft, _now: u64) -> Result<String, Fault> {
        self.change(|database| {
            let Some(item) = &draft.item else {
                return add(database, draft);
            };
            let id = find(database, &item.id)?;
            let bin = database.recycle_bin().map(|bin| bin.id());
            let unchanged = current_folder(database, id).is_some_and(|current| current == draft.folder.trim());
            let mut entry = database.entry_mut(id).ok_or(Fault::NotFound)?;
            entry.edit_tracking(|tracked| write(&mut tracked.as_mut(), draft));
            entry.times.last_modification = Some(Times::now());
            if Some(entry.as_ref().parent().id()) != bin && !unchanged {
                let group = group_for(database, &draft.folder);
                place(database, id, group)?;
            }
            Ok(item.id.clone())
        })
    }

    fn save_all(&mut self, drafts: &[Draft], _now: u64) -> Result<usize, Fault> {
        self.change(|database| {
            for draft in drafts {
                add(database, draft)?;
            }
            Ok(drafts.len())
        })
    }

    fn trash(&mut self, id: &str, _now: u64) -> Result<(), Fault> {
        self.change(|database| {
            let entry = find(database, id)?;
            let bin = bin_of(database);
            place(database, entry, bin)
        })
    }

    fn restore(&mut self, id: &str) -> Result<(), Fault> {
        self.change(|database| {
            let entry = find(database, id)?;
            let bin = database.recycle_bin().map(|bin| bin.id());
            let root = database.root().id();
            let back = database
                .entry(entry)
                .and_then(|found| found.previous_parent().map(|group| group.id()))
                .filter(|group| Some(*group) != bin)
                .unwrap_or(root);
            place(database, entry, back)
        })
    }

    fn purge(&mut self, id: &str) -> Result<(), Fault> {
        self.change(|database| {
            let entry = find(database, id)?;
            database.entry_mut(entry).ok_or(Fault::NotFound)?.remove();
            database.deleted_objects.insert(entry.uuid(), Some(Times::now()));
            Ok(())
        })
    }

    fn sync(&mut self) -> Result<(), Fault> {
        if self.open.is_some() { self.refresh() } else { Ok(()) }
    }

    fn follow_file(&mut self) {
        let at = stamp(&self.path);
        if self.open.as_ref().is_none_or(|open| at == open.unread) {
            return;
        }
        if let Err(fault) = self.refresh() {
            eprintln!("glide-keychain: {} keeps its last copy, the changed file was not read ({fault})", self.id);
            if let Some(open) = self.open.as_mut() {
                open.unread = at;
            }
        }
    }

    fn rename(&mut self, name: &str) {
        if !name.trim().is_empty() {
            self.name = name.trim().to_string();
        }
    }

    fn forget(&mut self) -> Result<(), Fault> {
        self.open = None;
        Ok(())
    }

    fn registration(&self) -> Option<Registered> {
        Some(self.registered())
    }
}
