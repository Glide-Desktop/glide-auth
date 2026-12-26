use std::collections::HashMap;

use serde_json::Value;

use super::api::{ApiError, field, list, text};
use super::changes::with_id;
use super::cipher::Keys;
use super::crypto::{PrivateKey, SymmetricKey};
use super::sync::{Fresh, normalize, rebase};
use super::{Bitwarden, Pending, StoredClash, SyncDone, SyncJob, cipher};
use crate::provider::{Fault, Record};

const SYNC_EVERY: u64 = 300;
const RETRY_AFTER: u64 = 120;

impl Bitwarden {
    pub(super) fn adopt(&mut self, cache: &Value) -> Result<(), Fault> {
        let open = self.opened_mut()?;
        let (keys, folders, records, raw) = decode(cache, &open.keys.user);
        open.keys = keys;
        open.folders = folders;
        open.records = records;
        open.raw = raw;
        Ok(())
    }

    pub fn inherit_offline(&mut self, offline: Value) {
        let Ok((queue, clashes)) = serde_json::from_value::<(Vec<Pending>, Vec<StoredClash>)>(offline) else {
            return;
        };
        let mut merged = queue;
        merged.append(&mut self.account.queue);
        self.account.queue = normalize(merged);
        for clash in clashes {
            self.account.clashes.retain(|known| known.id != clash.id);
            self.account.clashes.push(clash);
        }
        self.wanted = true;
        if self.open.is_some() {
            self.apply_queue_locally();
        }
        if let Err(fault) = self.save_account() {
            eprintln!("glide-keychain: {} could not keep its offline changes ({fault})", self.account.id);
        }
    }

    #[must_use]
    pub fn prepare_sync(&mut self, force: bool, now: u64) -> Option<SyncJob> {
        let open = self.open.as_ref()?;
        if self.syncing {
            return None;
        }
        let rested = now.saturating_sub(self.attempted) >= RETRY_AFTER;
        let stale = self.account.synced_at.is_none_or(|at| now.saturating_sub(at) >= SYNC_EVERY);
        let asked = force || self.wanted;
        if !(asked || (rested && stale)) {
            return None;
        }
        let known = self.account.revision.filter(|_| !asked && self.account.queue.is_empty());
        let job = SyncJob { session: open.session.clone(), queue: self.account.queue.clone(), known };
        self.syncing = true;
        self.quiet = known.is_some();
        self.wanted = false;
        self.attempted = now;
        Some(job)
    }

    pub fn apply_sync(&mut self, done: SyncDone, now: u64) -> bool {
        self.syncing = false;
        let quiet = std::mem::take(&mut self.quiet);
        let before = (self.offline, self.failure.clone());
        let SyncDone { session, consumed, flushed, fresh } = done;
        let fetched = matches!(fresh, Ok(Some(_)));
        let renewed = self.account.refresh != session.sealed_refresh();
        self.account.refresh = session.sealed_refresh();
        if let Some(open) = self.open.as_mut() {
            open.session.adopt_tokens(&session);
        }
        match fresh {
            Err(ApiError::Offline(reason)) => {
                eprintln!("glide-keychain: {} stays on its cached copy ({reason})", self.account.id);
                self.offline = true;
            }
            Err(error) => {
                eprintln!("glide-keychain: {} did not sync ({error})", self.account.id);
                self.failure = Some(error.to_string());
            }
            Ok(None) => {
                self.offline = false;
                self.failure = None;
                self.account.synced_at = Some(now);
            }
            Ok(Some(Fresh { revision, vault: fresh })) => {
                let later = self.account.queue.split_off(consumed.min(self.account.queue.len()));
                let mut queue: Vec<Pending> =
                    flushed.kept.into_iter().chain(later).map(|pending| pending.renamed(&flushed.renamed)).collect();
                if !flushed.stale {
                    queue = rebase(queue, &flushed.touched, &fresh);
                }
                self.account.queue = normalize(queue);
                for clash in flushed.clashes {
                    self.account.clashes.retain(|known| known.id != clash.id);
                    self.account.clashes.push(clash);
                }
                self.offline = flushed.offline;
                self.failure = flushed.failure;
                self.account.synced_at = Some(now);
                self.account.revision = revision;
                if self.open.is_some() {
                    if let Err(fault) = self.adopt(&fresh) {
                        eprintln!("glide-keychain: {} could not read its sync ({fault})", self.account.id);
                    }
                    self.apply_queue_locally();
                }
                self.account.cache = Some(fresh);
                if (!self.account.queue.is_empty() && !self.offline) || flushed.stale {
                    self.wanted = true;
                }
            }
        }
        if (fetched || renewed)
            && let Err(fault) = self.save_account()
        {
            eprintln!("glide-keychain: {} could not be saved ({fault})", self.account.id);
        }
        !quiet || fetched || before != (self.offline, self.failure.clone())
    }

    pub(super) fn clash_records(&self, clash: &StoredClash) -> Option<(Record, Record)> {
        let open = self.open.as_ref()?;
        let local = cipher::record(&with_id(&clash.body, &clash.id), &open.keys, &open.folders).ok()?;
        let remote = if clash.server.is_null() {
            Record { id: clash.id.clone(), ..Record::default() }
        } else {
            cipher::record(&clash.server, &open.keys, &open.folders).ok()?
        };
        Some((local, remote))
    }
}

fn decode(cache: &Value, user: &SymmetricKey) -> (Keys, HashMap<String, String>, Vec<Record>, HashMap<String, Value>) {
    let profile = field(cache, "profile").cloned().unwrap_or(Value::Null);
    let mut orgs = HashMap::new();
    if let Some(private) = text(&profile, "privateKey").and_then(|value| PrivateKey::from_encrypted(user, value).ok()) {
        for org in list(&profile, "organizations") {
            if let (Some(id), Some(key)) = (text(org, "id"), text(org, "key"))
                && let Ok(key) = private.decrypt_key(key)
            {
                orgs.insert(id.to_string(), key);
            }
        }
    }
    let keys = Keys { user: user.clone(), orgs, owner: text(&profile, "id").map(str::to_string) };
    let mut folders = HashMap::new();
    for folder in list(cache, "folders") {
        if let (Some(id), Some(name)) = (text(folder, "id"), text(folder, "name"))
            && let Ok(name) = user.decrypt_text(name)
        {
            folders.insert(id.to_string(), name);
        }
    }
    let mut records = Vec::new();
    let mut raw = HashMap::new();
    for item in list(cache, "ciphers") {
        match cipher::record(item, &keys, &folders) {
            Ok(record) => {
                raw.insert(record.id.clone(), item.clone());
                records.push(record);
            }
            Err(err) => eprintln!("glide-keychain: skipped a Bitwarden item that does not decrypt ({err})"),
        }
    }
    (keys, folders, records, raw)
}
