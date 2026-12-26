use std::collections::HashSet;

use glide_ipc::keychain::{Draft, Request};
use serde_json::{Value, json};

use super::api::{ApiError, text};
use super::sync::{NEW_PREFIX, is_new, normalize, rebase};
use super::{Bitwarden, ChangeDone, ChangeJob, Pending, cipher, crypto, now};
use crate::provider::{Fault, Record};

impl Bitwarden {
    pub(super) fn apply_locally(&mut self, pending: &Pending, at: u64) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        match pending {
            Pending::Save { id, body, folder, .. } => {
                let mut body = with_id(body, id);
                // The request leaves attachments out, but the item still has them.
                if let Some(attachments) = open.raw.get(id).and_then(|raw| raw.get("attachments")) {
                    body["attachments"] = attachments.clone();
                }
                if let Ok(mut record) = cipher::record(&body, &open.keys, &open.folders) {
                    if let Some(name) = folder.as_ref().and_then(|name| open.keys.user.decrypt_text(name).ok()) {
                        record.folder = name;
                    }
                    open.records.retain(|known| known.id != *id);
                    open.raw.insert(id.clone(), body);
                    open.records.push(record);
                }
            }
            Pending::Trash { id } => {
                if let Some(record) = open.records.iter_mut().find(|record| record.id == *id) {
                    record.deleted = Some(at.max(1));
                }
            }
            Pending::Restore { id } => {
                if let Some(record) = open.records.iter_mut().find(|record| record.id == *id) {
                    record.deleted = None;
                }
            }
            Pending::Purge { id } => {
                open.records.retain(|record| record.id != *id);
                open.raw.remove(id);
            }
        }
    }

    pub(super) fn apply_queue_locally(&mut self) {
        let at = now();
        for pending in self.account.queue.clone() {
            self.apply_locally(&pending, at);
        }
    }

    pub(super) fn enqueue(&mut self, pending: Pending) -> Result<(), Fault> {
        self.account.queue.push(pending);
        if !self.syncing {
            self.account.queue = normalize(std::mem::take(&mut self.account.queue));
        }
        self.wanted = true;
        self.save_account()
    }

    pub(super) fn adopt_cipher(&mut self, item: &Value) -> Result<String, Fault> {
        let open = self.opened_mut()?;
        let record = cipher::record(item, &open.keys, &open.folders)?;
        let id = record.id.clone();
        open.records.retain(|known| known.id != id);
        open.raw.insert(id.clone(), item.clone());
        open.records.push(record);
        self.cache_put("ciphers", item);
        self.save_account()?;
        Ok(id)
    }

    pub(super) fn known_folder(&self, name: &str) -> Option<String> {
        let name = name.trim();
        let open = self.open.as_ref()?;
        open.folders.iter().find(|(_, known)| known.as_str() == name).map(|(id, _)| id.clone())
    }

    pub(super) fn queued_for(&self, id: &str) -> bool {
        self.account.queue.iter().any(|pending| pending.id() == id)
    }

    /// Whether a change of `id` has to wait for the next sync instead of going to the server at once.
    fn must_wait(&self, id: &str) -> bool {
        self.syncing || self.offline || self.queued_for(id)
    }

    /// Makes the change here and leaves the server to the next sync.
    pub(super) fn change(&mut self, pending: Pending, at: u64) -> Result<(), Fault> {
        let known = self.opened()?.records.iter().any(|record| record.id == pending.id());
        if !known && !matches!(pending, Pending::Save { .. }) {
            return Err(Fault::NotFound);
        }
        self.apply_locally(&pending, at);
        self.enqueue(pending)
    }

    pub(super) fn pending_save(&self, draft: &Draft, now: u64) -> Result<Pending, Fault> {
        let open = self.opened()?;
        let existing = draft.item.as_ref().map(|item| item.id.as_str());
        let mut record = match existing {
            Some(id) => open.records.iter().find(|record| record.id == id).cloned().ok_or(Fault::NotFound)?,
            None => Record { created: now, ..Record::default() },
        };
        record.apply(draft, now);
        let raw = existing.and_then(|id| open.raw.get(id));
        let name = record.folder.as_str();
        let known = self.known_folder(name);
        let folder = if name.is_empty() || known.is_some() { None } else { Some(open.keys.user.encrypt_text(name)?) };
        let body = cipher::request(&record, raw, &open.keys, known.as_deref())?;
        let id = match existing {
            Some(id) => id.to_string(),
            None => format!("{NEW_PREFIX}{}", crypto::uuid_v4()?),
        };
        let base = raw.filter(|_| !is_new(&id)).and_then(|raw| text(raw, "revisionDate")).map(str::to_string);
        Ok(Pending::Save { id, body, base, folder })
    }

    pub(super) fn start_change(&mut self, request: &Request, now: u64) -> Option<ChangeJob> {
        let pending = match request {
            Request::Save { draft } => {
                if draft.item.as_ref().is_some_and(|item| is_new(&item.id)) {
                    return None;
                }
                self.pending_save(draft, now).ok()?
            }
            Request::Trash { item } => Pending::Trash { id: item.id.clone() },
            Request::Restore { item } => Pending::Restore { id: item.id.clone() },
            Request::Purge { item } => Pending::Purge { id: item.id.clone() },
            _ => return None,
        };
        let open = self.open.as_ref()?;
        let known = open.records.iter().any(|record| record.id == pending.id());
        if self.must_wait(pending.id()) || !(known || matches!(request, Request::Save { .. })) {
            return None;
        }
        if is_new(pending.id()) && known {
            return None;
        }
        let session = open.session.clone();
        // Until the call is back this counts as a sync: no other one starts, and other changes queue behind it.
        self.syncing = true;
        Some(ChangeJob { session, pending, now })
    }

    pub(super) fn end_change(&mut self, done: ChangeDone, now: u64) -> Result<String, Fault> {
        self.syncing = false;
        let ChangeDone { session, pending, folder, result } = done;
        self.account.refresh = session.sealed_refresh();
        if let Some(open) = self.open.as_mut() {
            open.session.adopt_tokens(&session);
        }
        if let Some(folder) = &folder {
            self.cache_put("folders", folder);
            if let Some(open) = self.open.as_mut()
                && let (Some(id), Some(name)) = (text(folder, "id"), text(folder, "name"))
                && let Ok(name) = open.keys.user.decrypt_text(name)
            {
                open.folders.insert(id.to_string(), name);
            }
        }
        let id = pending.id().to_string();
        let outdated = matches!(&pending, Pending::Save { base: Some(_), .. })
            && matches!(&result, Err(ApiError::Rejected(reason)) if reason.contains("out of date"));
        let outcome = match result {
            Ok(item) if matches!(pending, Pending::Save { .. }) => {
                self.offline = false;
                let id = text(&item, "id").unwrap_or(&id).to_string();
                self.cache_put("ciphers", &item);
                let server = json!({ "ciphers": [&item] });
                self.account.queue =
                    rebase(std::mem::take(&mut self.account.queue), &HashSet::from([id.clone()]), &server);
                // A vault locked in the meantime has no records to update; the cached copy is enough.
                if self.open.is_some() { self.adopt_cipher(&item) } else { self.save_account().map(|()| id) }
            }
            Ok(_) => {
                self.apply_locally(&pending, now);
                if let Pending::Purge { id } = &pending {
                    self.cache_drop("ciphers", id);
                }
                self.save_account().map(|()| id)
            }
            Err(error) if outdated || matches!(error, ApiError::Offline(_)) => {
                self.offline = !outdated;
                self.apply_locally(&pending, now);
                // It was made before anything that queued up while the call ran.
                self.account.queue.insert(0, pending);
                self.account.queue = normalize(std::mem::take(&mut self.account.queue));
                self.wanted = true;
                self.save_account().map(|()| id)
            }
            Err(error) => {
                self.note(&error);
                self.wanted |= matches!(error, ApiError::Rejected(_));
                let _ = self.save_account();
                Err(Fault::Failed(error.to_string()))
            }
        };
        self.apply_queue_locally();
        self.wanted |= !self.account.queue.is_empty();
        outcome
    }
}

pub(super) fn with_id(body: &Value, id: &str) -> Value {
    let mut body = body.clone();
    if let Some(object) = body.as_object_mut() {
        object.insert("id".into(), json!(id));
    }
    body
}
