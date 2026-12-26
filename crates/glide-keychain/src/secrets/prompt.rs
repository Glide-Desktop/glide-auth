use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use glide_ipc::keychain::{LOGIN, Response};
use zbus::fdo;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

use super::collection::{Change, collection_signal};
use super::{NONE, Secrets, item_path, lock, path};
use crate::service::unblock;
use crate::vault::Secret;

const PROMPT_WAIT: Duration = Duration::from_secs(90);
const PROMPT_POLL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub(super) enum Pending {
    Unlock(Vec<OwnedObjectPath>),
    Create { label: String, attributes: BTreeMap<String, String>, secret: Secret, content_type: String, replace: bool },
}

pub struct PromptObject {
    secrets: Arc<Secrets>,
    path: String,
}

#[zbus::interface(name = "org.freedesktop.Secret.Prompt")]
impl PromptObject {
    async fn prompt(
        &self, window_id: &str, #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) {
        let _ = window_id;
        match lock(&self.secrets.prompts).get_mut(&self.path) {
            Some((prompted, _)) => *prompted = true,
            None => return,
        }
        let requester = caller_program(&header, connection).await;
        let closed = self.secrets.service.prompts_closed();
        let events = Arc::clone(&self.secrets.events);
        unblock(move || events(Response::UnlockRequested { vault: Some(LOGIN.into()), requester })).await;
        let (secrets, path, bus) = (Arc::clone(&self.secrets), self.path.clone(), connection.clone());
        let spawned = std::thread::Builder::new().name("glide-secrets-prompt".into()).spawn(move || {
            let started = Instant::now();
            while !secrets.unlocked() && started.elapsed() < PROMPT_WAIT {
                if !lock(&secrets.prompts).contains_key(&path) {
                    return;
                }
                std::thread::sleep(PROMPT_POLL);
                if secrets.service.prompts_closed() != closed && !secrets.unlocked() {
                    break;
                }
            }
            let Some((_, pending)) = lock(&secrets.prompts).remove(&path) else {
                return;
            };
            let (dismissed, result) = if secrets.unlocked() {
                secrets.after_unlock(&bus, &pending)
            } else {
                (true, dismissed_result(&pending))
            };
            let _ = glide_bus::block_on(complete(&bus, &path, dismissed, result));
        });
        if let Err(err) = spawned {
            let removed = lock(&self.secrets.prompts).remove(&self.path);
            if let Some((_, pending)) = removed {
                let _ = complete(connection, &self.path, true, dismissed_result(&pending)).await;
            }
            eprintln!("glide-keychain: a Secret Service prompt could not wait for the unlock ({err})");
        }
    }

    async fn dismiss(&self, #[zbus(connection)] connection: &zbus::Connection) {
        let removed = lock(&self.secrets.prompts).remove(&self.path);
        if let Some((_, pending)) = removed {
            let _ = complete(connection, &self.path, true, dismissed_result(&pending)).await;
        }
    }

    #[zbus(signal)]
    async fn completed(emitter: &SignalEmitter<'_>, dismissed: bool, result: Variant<'_>) -> zbus::Result<()>;
}

impl Secrets {
    fn after_unlock(self: &Arc<Self>, connection: &zbus::Connection, pending: &Pending) -> (bool, OwnedVariant) {
        match pending {
            Pending::Unlock(objects) => (false, Variant::from(objects.clone()).try_into().expect("ao is owned")),
            Pending::Create { .. } => match self.create(pending) {
                Ok((id, created)) => {
                    glide_bus::block_on(self.sync_objects(connection.object_server()));
                    if created {
                        let _ = glide_bus::block_on(collection_signal(connection, Change::Created, id));
                    }
                    (false, Variant::from(item_path(id)).try_into().expect("o is owned"))
                }
                Err(_) => (true, dismissed_result(pending)),
            },
        }
    }

    pub(super) async fn prompt(self: &Arc<Self>, pending: Pending, connection: &zbus::Connection) -> OwnedObjectPath {
        let prompt = self.new_path("prompt");
        lock(&self.prompts).insert(prompt.clone(), (false, pending));
        let object = PromptObject { secrets: Arc::clone(self), path: prompt.clone() };
        let _ = connection.object_server().at(prompt.as_str(), object).await;
        // Drop a prompt nobody calls Prompt on, so its pending secret does not stay in memory.
        let (secrets, at, connection) = (Arc::clone(self), prompt.clone(), connection.clone());
        let spawned = std::thread::Builder::new().name("glide-secrets-prompt-expiry".into()).spawn(move || {
            std::thread::sleep(PROMPT_WAIT);
            let mut prompts = lock(&secrets.prompts);
            if prompts.get(&at).is_some_and(|(prompted, _)| !prompted) {
                prompts.remove(&at);
                drop(prompts);
                let _ = glide_bus::block_on(connection.object_server().remove::<PromptObject, _>(at.as_str()));
            }
        });
        if let Err(err) = spawned {
            eprintln!("glide-keychain: a Secret Service prompt cannot expire ({err})");
        }
        path(&prompt)
    }
}

/// The Completed result of a dismissed prompt, typed as the call that made it returns.
fn dismissed_result(pending: &Pending) -> OwnedVariant {
    match pending {
        Pending::Unlock(_) => Variant::from(Vec::<OwnedObjectPath>::new()).try_into().expect("ao is owned"),
        Pending::Create { .. } => Variant::from(path(NONE)).try_into().expect("o is owned"),
    }
}

async fn caller_program(header: &zbus::message::Header<'_>, connection: &zbus::Connection) -> Option<String> {
    let sender = header.sender()?.to_owned();
    let proxy = fdo::DBusProxy::new(connection).await.ok()?;
    let pid = proxy.get_connection_unix_process_id(sender.into()).await.ok()?;
    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|path| path.display().to_string())
}

async fn complete(connection: &zbus::Connection, at: &str, dismissed: bool, result: OwnedVariant) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(connection, at.to_string())?;
    PromptObject::completed(&emitter, dismissed, Variant::from(result)).await?;
    let _ = connection.object_server().remove::<PromptObject, _>(at).await;
    Ok(())
}
