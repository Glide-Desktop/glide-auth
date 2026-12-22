use serde_json::{Value, json};

use super::api::{ApiError, text};
use super::sync::{is_new, normalize};
use super::{Bitwarden, Pending, cipher, now, sync};
use crate::provider::Fault;

impl Bitwarden {
    pub(super) fn apply_locally(&mut self, pending: &Pending, at: u64) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        match pending {
            Pending::Save { id, body, .. } => {
                let body = with_id(body, id);
                if let Ok(record) = cipher::record(&body, &open.keys, &open.folders) {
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

    pub(super) fn folder_id(&mut self, name: &str, now: u64) -> Option<String> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        if let Some(id) = self.known_folder(name) {
            return Some(id);
        }
        let sealed = self.open.as_ref()?.keys.user.encrypt_text(name).ok()?;
        let created =
            self.call(now, |client, token| client.post("/folders", token, &json!({ "name": sealed }))).ok()?;
        let id = text(&created, "id")?.to_string();
        if let Some(open) = self.open.as_mut() {
            open.folders.insert(id.clone(), name.to_string());
        }
        self.cache_put("folders", &created);
        Some(id)
    }

    pub(super) fn queued_for(&self, id: &str) -> bool {
        self.account.queue.iter().any(|pending| pending.id() == id)
    }

    pub(super) fn change(&mut self, pending: Pending, at: u64) -> Result<(), Fault> {
        if self.syncing || self.offline || is_new(pending.id()) || self.queued_for(pending.id()) {
            self.apply_locally(&pending, at);
            return self.enqueue(pending);
        }
        match self.with_session(|session| sync::push(session, &pending, at)) {
            Ok(_) => {
                self.apply_locally(&pending, at);
                if let Pending::Purge { id } = &pending {
                    self.cache_drop("ciphers", id);
                }
                self.save_account()
            }
            Err(ApiError::Offline(_)) => {
                self.offline = true;
                self.apply_locally(&pending, at);
                self.enqueue(pending)
            }
            Err(error) => {
                self.note(&error);
                Err(Fault::Failed(error.to_string()))
            }
        }
    }
}

pub(super) fn with_id(body: &Value, id: &str) -> Value {
    let mut body = body.clone();
    if let Some(object) = body.as_object_mut() {
        object.insert("id".into(), json!(id));
    }
    body
}
