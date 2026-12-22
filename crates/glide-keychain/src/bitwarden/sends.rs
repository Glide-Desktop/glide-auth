use glide_ipc::keychain::{Hidden, Send, SendDraft};
use serde_json::{Value, json};

use super::api::{field, list, number, text};
use super::crypto::SymmetricKey;
use super::remote::{Step, Then};
use super::{Bitwarden, Remote, crypto, dates, now};
use crate::provider::Fault;

impl Bitwarden {
    pub(super) fn send_of(&self, raw: &Value) -> Option<Send> {
        let open = self.open.as_ref()?;
        let secret = open.keys.user.decrypt(text(raw, "key")?).ok()?;
        let key = SymmetricKey::send_key(&secret);
        let name = key.decrypt_text(text(raw, "name")?).ok()?;
        let access = text(raw, "accessId")?;
        Some(Send {
            vault: self.account.id.clone(),
            id: text(raw, "id")?.to_string(),
            name,
            link: self.endpoints.send_link(access, &secret),
            created: text(raw, "revisionDate").and_then(dates::parse).unwrap_or(0),
            expires: text(raw, "expirationDate").and_then(dates::parse),
            deletion: text(raw, "deletionDate").and_then(dates::parse).unwrap_or(0),
            max_access: number(raw, "maxAccessCount").map(|count| count as u32),
            access_count: number(raw, "accessCount").unwrap_or(0) as u32,
            disabled: field(raw, "disabled").and_then(Value::as_bool).unwrap_or(false),
            has_password: text(raw, "password").is_some_and(|hash| !hash.is_empty()),
            hide_text: field(raw, "text")
                .and_then(|text| field(text, "hidden"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            hide_email: field(raw, "hideEmail").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    pub fn create_send(&mut self, draft: &SendDraft) -> Result<Send, Fault> {
        let remote = self.begin_create_send(draft)?;
        self.run_here(remote)?.ok_or(Fault::NotFound)
    }

    pub fn edit_send(&mut self, id: &str, draft: &SendDraft, keep_password: bool) -> Result<Send, Fault> {
        let remote = self.begin_edit_send(id, draft, keep_password)?;
        self.run_here(remote)?.ok_or(Fault::NotFound)
    }

    pub fn delete_send(&mut self, id: &str) -> Result<(), Fault> {
        let remote = self.begin_delete_send(id)?;
        self.run_here(remote).map(drop)
    }

    pub(super) fn begin_create_send(&self, draft: &SendDraft) -> Result<Remote, Fault> {
        let at = now();
        let open = self.opened()?;
        let secret: [u8; 16] = crypto::random_bytes()?;
        let sealed = open.keys.user.encrypt(&secret)?;
        let body = send_body(draft, &secret, &sealed, false, at)?;
        self.remote(at, vec![Step::Post("/sends".into(), body)], Then::Send)
    }

    pub(super) fn begin_edit_send(&self, id: &str, draft: &SendDraft, keep_password: bool) -> Result<Remote, Fault> {
        let at = now();
        let open = self.opened()?;
        let raw = self.raw_sends().into_iter().find(|raw| text(raw, "id") == Some(id)).ok_or(Fault::NotFound)?;
        let sealed = text(&raw, "key").ok_or(Fault::NotFound)?;
        let secret = open.keys.user.decrypt(sealed)?;
        let disabled = field(&raw, "disabled").and_then(Value::as_bool).unwrap_or(false);
        let body = send_body(draft, &secret, sealed, disabled, at)?;
        let had_password = text(&raw, "password").is_some_and(|hash| !hash.is_empty());
        let mut steps = vec![Step::Put(format!("/sends/{id}"), Some(body))];
        if had_password && !keep_password && draft.password.as_ref().is_none_or(Hidden::is_empty) {
            steps.push(Step::Put(format!("/sends/{id}/remove-password"), None));
        }
        self.remote(at, steps, Then::Send)
    }

    pub(super) fn begin_disable_send(&self, id: &str) -> Result<Remote, Fault> {
        let mut raw = self.raw_sends().into_iter().find(|raw| text(raw, "id") == Some(id)).ok_or(Fault::NotFound)?;
        if let Some(object) = raw.as_object_mut() {
            object.insert("disabled".into(), json!(true));
            object.remove("password");
        }
        self.remote(now(), vec![Step::Put(format!("/sends/{id}"), Some(raw))], Then::DisableSend)
    }

    pub(super) fn begin_delete_send(&self, id: &str) -> Result<Remote, Fault> {
        self.remote(now(), vec![Step::Delete(format!("/sends/{id}"))], Then::DeleteSend(id.to_string()))
    }

    pub(super) fn keep_send(&mut self, raw: &Value) -> Result<Send, Fault> {
        self.cache_put("sends", raw);
        self.save_account()?;
        self.send_of(raw).ok_or_else(|| Fault::Failed("the server returned an unreadable send".into()))
    }

    pub(super) fn raw_sends(&self) -> Vec<Value> {
        self.account.cache.as_ref().map(|cache| list(cache, "sends").to_vec()).unwrap_or_default()
    }
}

fn send_body(draft: &SendDraft, secret: &[u8], sealed: &str, disabled: bool, at: u64) -> Result<Value, Fault> {
    let key = SymmetricKey::send_key(secret);
    let ends = dates::format(at + u64::from(draft.lifetime_hours.max(1)) * 3600);
    let password = draft
        .password
        .as_ref()
        .filter(|password| !password.is_empty())
        .map(|password| crypto::send_password_hash(password.expose(), secret));
    Ok(json!({
        "type": 0,
        "name": key.encrypt_text(draft.name.trim())?,
        "notes": Value::Null,
        "key": sealed,
        "maxAccessCount": draft.max_access,
        "expirationDate": ends,
        "deletionDate": ends,
        "text": { "text": key.encrypt_text(draft.text.expose())?, "hidden": draft.hide_text },
        "file": Value::Null,
        "password": password,
        "disabled": disabled,
        "hideEmail": draft.hide_email,
    }))
}
