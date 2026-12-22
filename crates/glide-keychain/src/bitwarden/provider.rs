use std::collections::HashMap;

use glide_ipc::keychain::{Conflict, Draft, Hidden, ItemRef, Request, Send, SyncState, Vault, VaultKind};
use serde_json::Value;
use zeroize::Zeroizing;

use super::api::{ApiError, field, text};
use super::crypto::SymmetricKey;
use super::sync::{NEW_PREFIX, is_new};
use super::{Bitwarden, Pending, Remote, RemoteDone, SyncDone, SyncJob, cipher, crypto, now};
use crate::provider::{Fault, Provider, Record};

impl Provider for Bitwarden {
    fn vault(&self) -> Vault {
        let sync = if self.syncing {
            SyncState::Syncing
        } else if let Some(message) = &self.failure {
            SyncState::Failed { message: message.clone() }
        } else if self.offline || !self.account.queue.is_empty() {
            SyncState::Offline { pending: self.account.queue.len() as u32 }
        } else if let Some(at) = self.account.synced_at {
            SyncState::Synced { at }
        } else {
            SyncState::Syncing
        };
        Vault {
            id: self.account.id.clone(),
            name: self.account.name.clone(),
            kind: VaultKind::Bitwarden,
            account: self.account.email.clone(),
            server: host_of(&self.account.server),
            exists: true,
            unlocked: self.open.is_some(),
            sync,
            count: self.open.as_ref().map_or(0, |open| open.records.iter().filter(|r| r.deleted.is_none()).count())
                as u32,
        }
    }

    fn exists(&self) -> bool {
        true
    }

    fn unlocked(&self) -> bool {
        self.open.is_some()
    }

    fn unlock(&mut self, password: &Hidden) -> Result<(), Fault> {
        let master = crypto::master_key(password.expose().as_bytes(), &self.account.email, self.account.kdf)?;
        let user = SymmetricKey::stretch(&master)
            .decrypt_key(&self.account.protected_key)
            .map_err(|_| Fault::WrongPassword)?;
        let hash = Zeroizing::new(crypto::master_password_hash(&master, password.expose().as_bytes()));
        self.open_with(user, hash, None);
        if let Some(cache) = self.account.cache.clone() {
            self.adopt(&cache)?;
            self.apply_queue_locally();
        }
        self.wanted = true;
        Ok(())
    }

    fn lock(&mut self) {
        self.open = None;
    }

    fn records(&self) -> Result<&[Record], Fault> {
        Ok(&self.opened()?.records)
    }

    fn folders(&self) -> Result<Vec<String>, Fault> {
        let mut names: Vec<String> = self.opened()?.folders.values().cloned().collect();
        names.sort();
        Ok(names)
    }

    fn save(&mut self, draft: &Draft, now: u64) -> Result<String, Fault> {
        let open = self.opened()?;
        let existing = draft.item.as_ref().map(|item| item.id.clone());
        let mut record = match &existing {
            Some(id) => open.records.iter().find(|record| record.id == *id).cloned().ok_or(Fault::NotFound)?,
            None => Record { created: now, ..Record::default() },
        };
        record.apply(draft, now);
        let raw = existing.as_ref().and_then(|id| open.raw.get(id).cloned());
        let queued =
            self.syncing || self.offline || existing.as_deref().is_some_and(|id| is_new(id) || self.queued_for(id));
        let folder = if queued && self.offline {
            self.known_folder(&record.folder)
        } else {
            self.folder_id(&record.folder.clone(), now)
        };
        let body = cipher::request(&record, raw.as_ref(), &self.opened()?.keys, folder.as_deref())?;
        if !queued {
            let attempt = match &existing {
                Some(id) => self.call(now, |client, token| client.put(&format!("/ciphers/{id}"), token, Some(&body))),
                None => self.call(now, |client, token| client.post("/ciphers", token, &body)),
            };
            match attempt {
                Ok(item) => {
                    self.offline = false;
                    return self.adopt_cipher(&item);
                }
                Err(ApiError::Offline(_)) => self.offline = true,
                Err(error) => {
                    self.note(&error);
                    return Err(Fault::Failed(error.to_string()));
                }
            }
        }
        let id = match existing {
            Some(id) => id,
            None => format!("{NEW_PREFIX}{}", crypto::uuid_v4()?),
        };
        let base =
            if is_new(&id) { None } else { raw.as_ref().and_then(|raw| text(raw, "revisionDate")).map(str::to_string) };
        let pending = Pending::Save { id: id.clone(), body, base };
        self.apply_locally(&pending, now);
        self.enqueue(pending)?;
        Ok(id)
    }

    fn trash(&mut self, id: &str, now: u64) -> Result<(), Fault> {
        self.opened()?.records.iter().find(|record| record.id == id).ok_or(Fault::NotFound)?;
        self.change(Pending::Trash { id: id.into() }, now)
    }

    fn restore(&mut self, id: &str) -> Result<(), Fault> {
        self.opened()?.records.iter().find(|record| record.id == id).ok_or(Fault::NotFound)?;
        self.change(Pending::Restore { id: id.into() }, now())
    }

    fn purge(&mut self, id: &str) -> Result<(), Fault> {
        self.opened()?.records.iter().find(|record| record.id == id).ok_or(Fault::NotFound)?;
        self.change(Pending::Purge { id: id.into() }, now())
    }

    fn sync(&mut self) -> Result<(), Fault> {
        self.opened()?;
        self.wanted = true;
        Ok(())
    }

    fn conflicts(&self) -> Vec<Conflict> {
        let reuse = HashMap::new();
        self.account
            .clashes
            .iter()
            .filter_map(|clash| {
                let (local, remote) = self.clash_records(clash)?;
                Some(Conflict {
                    item: ItemRef::new(&self.account.id, &clash.id),
                    local: crate::daemon::record_detail(&self.account.id, &local, &reuse),
                    local_modified: local.modified,
                    remote: crate::daemon::record_detail(&self.account.id, &remote, &reuse),
                    remote_modified: remote.modified,
                    local_password: Hidden::new(local.password_text()),
                    remote_password: Hidden::new(remote.password_text()),
                })
            })
            .collect()
    }

    fn sends(&self) -> Result<Vec<Send>, Fault> {
        self.opened()?;
        Ok(self.raw_sends().iter().filter_map(|raw| self.send_of(raw)).collect())
    }

    fn send_text(&self, id: &str) -> Result<Hidden, Fault> {
        let open = self.opened()?;
        let raw = self.raw_sends().into_iter().find(|raw| text(raw, "id") == Some(id)).ok_or(Fault::NotFound)?;
        let secret = open.keys.user.decrypt(text(&raw, "key").ok_or(Fault::NotFound)?)?;
        let sealed = field(&raw, "text").and_then(|body| text(body, "text")).ok_or(Fault::NotFound)?;
        Ok(Hidden::new(SymmetricKey::send_key(&secret).decrypt_text(sealed)?))
    }

    fn rename(&mut self, name: &str) {
        if !name.is_empty() {
            self.account.name = name.to_string();
            let _ = self.save_account();
        }
    }

    fn take_offline(&mut self) -> Option<Value> {
        let queue = std::mem::take(&mut self.account.queue);
        let clashes = std::mem::take(&mut self.account.clashes);
        if queue.is_empty() && clashes.is_empty() {
            return None;
        }
        serde_json::to_value((queue, clashes)).ok()
    }

    fn forget(&mut self) -> Result<(), Fault> {
        self.open = None;
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Fault::Failed(err.to_string())),
        }
    }

    fn begin_sync(&mut self, force: bool, now: u64) -> Option<SyncJob> {
        self.prepare_sync(force, now)
    }

    fn finish_sync(&mut self, done: SyncDone, now: u64) {
        self.apply_sync(done, now);
    }

    fn begin_remote(&mut self, request: &Request) -> Result<Remote, Fault> {
        Self::begin_remote(self, request)
    }

    fn finish_remote(&mut self, done: RemoteDone) -> Result<Option<Send>, Fault> {
        Self::finish_remote(self, done)
    }
}

fn host_of(server: &str) -> String {
    let rest = server.split_once("://").map_or(server, |(_, rest)| rest);
    rest.trim_end_matches('/').to_string()
}
