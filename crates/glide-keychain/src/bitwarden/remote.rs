use glide_ipc::keychain::{Keep, Request, Send};
use serde_json::Value;

use super::api::{ApiError, field};
use super::session::Session;
use super::{Bitwarden, now};
use crate::provider::Fault;

/// Server calls for one change, run by `Remote::run` while the daemon is not locked.
#[derive(Debug)]
pub struct Remote {
    session: Session,
    at: u64,
    steps: Vec<Step>,
    then: Then,
}

impl Remote {
    #[must_use]
    pub fn run(self) -> RemoteDone {
        let Self { mut session, at, steps, then } = self;
        let mut result = Ok(None);
        for step in &steps {
            result = session
                .call(at, |client, token| match step {
                    Step::Post(path, body) => client.post(path, token, body),
                    Step::Put(path, body) => client.put(path, token, body.as_ref()),
                    Step::Delete(path) => client.delete(path, token),
                })
                .map(Some);
            if result.is_err() {
                break;
            }
        }
        RemoteDone { session, then, result }
    }
}

#[derive(Debug)]
pub(super) enum Step {
    Post(String, Value),
    Put(String, Option<Value>),
    Delete(String),
}

#[derive(Debug)]
pub(super) enum Then {
    Resolve(String),
    Send,
    DisableSend,
    DeleteSend(String),
}

#[derive(Debug)]
pub struct RemoteDone {
    session: Session,
    then: Then,
    result: Result<Option<Value>, ApiError>,
}

impl Bitwarden {
    pub(super) fn remote(&self, at: u64, steps: Vec<Step>, then: Then) -> Result<Remote, Fault> {
        Ok(Remote { session: self.opened()?.session.clone(), at, steps, then })
    }

    pub fn begin_remote(&mut self, request: &Request) -> Result<Remote, Fault> {
        match request {
            Request::Resolve { item, keep } => self.begin_resolve(&item.id, *keep),
            Request::CreateSend { draft } => self.begin_create_send(draft),
            Request::EditSend { id, draft, keep_password } => self.begin_edit_send(id, draft, *keep_password),
            Request::DisableSend { id, .. } => self.begin_disable_send(id),
            Request::DeleteSend { id, .. } => self.begin_delete_send(id),
            _ => Err(Fault::Unsupported),
        }
    }

    /// Applies a `Remote` that ran; returns the send it made or changed, if any.
    pub fn finish_remote(&mut self, done: RemoteDone) -> Result<Option<Send>, Fault> {
        let RemoteDone { session, then, result } = done;
        if let Some(open) = self.open.as_mut() {
            open.session.adopt_tokens(&session);
        }
        if session.sealed_refresh() != self.account.refresh {
            self.account.refresh = session.sealed_refresh();
            let _ = self.save_account();
        }
        match then {
            Then::Resolve(id) => {
                let item = result.map_err(|error| Fault::Failed(error.to_string()))?;
                self.account.clashes.retain(|known| known.id != id);
                if let Some(item) = item {
                    self.adopt_cipher(&item)?;
                }
                self.wanted = true;
                self.save_account()?;
                Ok(None)
            }
            Then::Send => {
                let raw = result.map_err(|error| send_fault(&error))?.unwrap_or_default();
                self.keep_send(&raw).map(Some)
            }
            Then::DisableSend => {
                let updated = result.map_err(|error| Fault::Failed(error.to_string()))?.unwrap_or_default();
                self.cache_put("sends", &updated);
                self.save_account()?;
                Ok(None)
            }
            Then::DeleteSend(id) => {
                result.map_err(|error| Fault::Failed(error.to_string()))?;
                self.cache_drop("sends", &id);
                self.save_account()?;
                Ok(None)
            }
        }
    }

    pub(super) fn run_here(&mut self, remote: Remote) -> Result<Option<Send>, Fault> {
        self.finish_remote(remote.run())
    }

    pub fn resolve(&mut self, id: &str, keep: Keep) -> Result<(), Fault> {
        let remote = self.begin_resolve(id, keep)?;
        self.run_here(remote).map(drop)
    }

    fn begin_resolve(&mut self, id: &str, keep: Keep) -> Result<Remote, Fault> {
        self.opened()?;
        let clash = self.account.clashes.iter().find(|clash| clash.id == id).cloned().ok_or(Fault::NotFound)?;
        let mut body = clash.body.clone();
        if let Some(object) = body.as_object_mut() {
            object.insert(
                "lastKnownRevisionDate".into(),
                field(&clash.server, "revisionDate").cloned().unwrap_or(Value::Null),
            );
            object.remove("id");
        }
        let steps = match keep {
            Keep::Remote => Vec::new(),
            Keep::Local | Keep::Both if clash.server.is_null() => vec![Step::Post("/ciphers".into(), body)],
            Keep::Local => vec![Step::Put(format!("/ciphers/{id}"), Some(body))],
            Keep::Both => vec![Step::Post("/ciphers".into(), body)],
        };
        self.remote(now(), steps, Then::Resolve(id.to_string()))
    }
}

fn send_fault(error: &ApiError) -> Fault {
    if let ApiError::Offline(_) = error {
        Fault::Failed("sending needs the server; you are offline".into())
    } else {
        Fault::Failed(error.to_string())
    }
}
