mod clients;
mod collection;
pub mod index;
mod item;
mod prompt;
mod service;
pub mod session;
pub mod sessions;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use zbus::fdo;
use zbus::{ObjectPath, OwnedObjectPath};

use self::index::Index;
use self::session::SessionKey;
use self::sessions::Sessions;
use crate::service::{Events, Service};
use crate::vault::{Item, Secret};

pub use clients::SessionObject;
use clients::watch_clients;
pub use collection::CollectionObject;
pub use item::ItemObject;
use prompt::Pending;
pub use prompt::PromptObject;
pub use service::ServiceObject;

pub const BUS_NAME: &str = "org.freedesktop.secrets";
pub const ROOT: &str = "/org/freedesktop/secrets";
pub const COLLECTION: &str = "/org/freedesktop/secrets/collection/login";
pub const DEFAULT_ALIAS: &str = "/org/freedesktop/secrets/aliases/default";
const NONE: &str = "/";
const GENERIC: &str = "org.freedesktop.Secret.Generic";

pub type SecretValue = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.Secret.Error")]
pub enum Error {
    #[zbus(error)]
    ZBus(zbus::Error),
    IsLocked(String),
    NoSession(String),
    NoSuchObject(String),
}

fn not_supported(what: &str) -> Error {
    Error::ZBus(zbus::Error::FDO(Box::new(fdo::Error::NotSupported(what.into()))))
}

fn path(text: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(text.to_string()).expect("Secret Service paths are valid object paths")
}

#[must_use]
pub fn item_path(id: u64) -> OwnedObjectPath {
    path(&format!("{COLLECTION}/{id}"))
}

#[must_use]
pub fn item_id(object: &str) -> Option<u64> {
    let rest = object.strip_prefix(COLLECTION).or_else(|| object.strip_prefix(DEFAULT_ALIAS))?;
    rest.strip_prefix('/')?.parse().ok()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

pub struct Secrets {
    service: Arc<Service>,
    events: Events,
    index_path: PathBuf,
    index: Mutex<Index>,
    sessions: Mutex<Sessions>,
    /// Pending prompts, with whether a client has called Prompt on them yet.
    prompts: Mutex<HashMap<String, (bool, Pending)>>,
    registered: Mutex<BTreeSet<u64>>,
    next: AtomicU64,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets").field("index", &self.index_path).finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Secrets {
    #[must_use]
    pub fn new(service: Arc<Service>, events: Events, index_path: PathBuf) -> Arc<Self> {
        let index = Index::load(&index_path);
        Arc::new(Self {
            service,
            events,
            index_path,
            index: Mutex::new(index),
            sessions: Mutex::new(Sessions::default()),
            prompts: Mutex::new(HashMap::new()),
            registered: Mutex::new(BTreeSet::new()),
            next: AtomicU64::new(1),
        })
    }

    async fn off<T: Send + 'static>(self: &Arc<Self>, work: impl FnOnce(&Self) -> T + Send + 'static) -> T {
        let secrets = Arc::clone(self);
        blocking::unblock(move || work(&secrets)).await
    }

    fn unlocked(&self) -> bool {
        self.service.daemon().app_secrets_unlocked()
    }

    /// Looks at the unlocked items without copying their secrets; `None` while the keyring is locked.
    fn with_items<T>(&self, read: impl FnOnce(&[Item]) -> T) -> Option<T> {
        self.service.daemon().app_secrets().ok().map(read)
    }

    fn refresh_index(&self) {
        self.with_items(|items| {
            let mut index = lock(&self.index);
            let fresh = Index::build(items, index.salt());
            if *index != fresh {
                fresh.save(&self.index_path);
                *index = fresh;
            }
        });
    }

    /// The ids of every item. Items that other code added or removed while unlocked reach the index here.
    fn known_ids(&self) -> Vec<u64> {
        let kept = lock(&self.index).ids();
        match self.with_items(|items| items.iter().map(|item| item.id).collect::<Vec<u64>>()) {
            Some(ids) => {
                let known: BTreeSet<u64> = ids.iter().copied().collect();
                if !known.iter().eq(kept.iter()) {
                    self.refresh_index();
                }
                ids
            }
            None => kept,
        }
    }

    fn search(&self, wanted: &BTreeMap<String, String>) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        let found = self.with_items(|items| {
            items
                .iter()
                .filter(|item| wanted.iter().all(|(key, value)| item.attributes.get(key) == Some(value)))
                .map(|item| item_path(item.id))
                .collect()
        });
        match found {
            Some(found) => (found, Vec::new()),
            None => (Vec::new(), lock(&self.index).matches(wanted).into_iter().map(item_path).collect()),
        }
    }

    fn item(&self, id: u64) -> Result<Item, Error> {
        self.with_items(|items| items.iter().find(|item| item.id == id).cloned())
            .ok_or_else(|| Error::IsLocked("the keychain is locked".into()))?
            .ok_or_else(|| Error::NoSuchObject(format!("no item {id}")))
    }

    fn secret_of(item: &Item, session: &ObjectPath<'_>, key: Option<&SessionKey>) -> Result<SecretValue, Error> {
        let content_type =
            if item.content_type.is_empty() { "text/plain".to_string() } else { item.content_type.clone() };
        let (parameters, value) = match key {
            Some(key) => key
                .seal(item.secret.expose())
                .ok_or_else(|| Error::ZBus(zbus::Error::Failure("the secret could not be sealed".into())))?,
            None => (Vec::new(), item.secret.expose().to_vec()),
        };
        Ok((session.to_owned().into(), parameters, value, content_type))
    }

    fn incoming(&self, secret: &SecretValue) -> Result<Secret, Error> {
        match self.check_session(&secret.0.as_ref())? {
            Some(key) => key
                .open(&secret.1, &secret.2)
                .map(|plain| Secret::new(plain.to_vec()))
                .ok_or_else(|| Error::ZBus(zbus::Error::Failure("the secret does not decrypt".into()))),
            None => Ok(Secret::new(secret.2.clone())),
        }
    }

    fn edit(&self, mut change: impl FnMut(&mut Vec<Item>, &mut u64)) -> Result<(), Error> {
        let result = self.service.daemon().edit_app_secrets(&mut change);
        result.map_err(|fault| match fault {
            crate::provider::Fault::Locked => Error::IsLocked("the keychain is locked".into()),
            other => Error::ZBus(zbus::Error::Failure(other.to_string())),
        })?;
        self.refresh_index();
        Ok(())
    }

    fn create(&self, pending: &Pending) -> Result<(u64, bool), Error> {
        let Pending::Create { label, attributes, secret, content_type, replace } = pending else {
            return Err(not_supported("not a create request"));
        };
        let at = now();
        let mut outcome = (0, false);
        self.edit(|items, next| {
            if *replace && let Some(existing) = items.iter_mut().find(|item| item.attributes == *attributes) {
                existing.label.clone_from(label);
                existing.secret = secret.clone();
                existing.content_type.clone_from(content_type);
                existing.modified = at;
                outcome = (existing.id, false);
                return;
            }
            *next += 1;
            let mut item = Item::new(crate::local::SERVICE_COLLECTION, label, at);
            item.id = *next;
            item.attributes = attributes.clone();
            item.secret = secret.clone();
            item.content_type.clone_from(content_type);
            outcome = (item.id, true);
            items.push(item);
        })?;
        Ok(outcome)
    }

    fn new_path(&self, kind: &str) -> String {
        format!("{ROOT}/{kind}/{}", self.next.fetch_add(1, Ordering::Relaxed))
    }

    async fn sync_objects(self: &Arc<Self>, server: &zbus::ObjectServer) {
        let wanted: BTreeSet<u64> = self.off(Self::known_ids).await.into_iter().collect();
        let (added, removed) = {
            let registered = lock(&self.registered);
            let added: Vec<u64> = wanted.difference(&registered).copied().collect();
            let removed: Vec<u64> = registered.difference(&wanted).copied().collect();
            (added, removed)
        };
        for id in added {
            let _ = server.at(item_path(id), ItemObject { secrets: Arc::clone(self), id }).await;
        }
        for id in removed {
            let _ = server.remove::<ItemObject, _>(item_path(id)).await;
        }
        *lock(&self.registered) = wanted;
    }
}

pub fn serve(connection: &glide_bus::Connection, secrets: &Arc<Secrets>) -> zbus::Result<()> {
    let server = connection.object_server();
    server.at(ROOT, ServiceObject { secrets: Arc::clone(secrets) })?;
    server.at(COLLECTION, CollectionObject { secrets: Arc::clone(secrets) })?;
    server.at(DEFAULT_ALIAS, CollectionObject { secrets: Arc::clone(secrets) })?;
    glide_bus::block_on(secrets.sync_objects(connection.inner().object_server()));
    if let Err(err) = watch_clients(connection, secrets) {
        eprintln!("glide-keychain: the Secret Service cannot tell when a client leaves ({err})");
    }
    Ok(())
}

pub fn claim(connection: &glide_bus::Connection, enabled: bool) {
    if enabled {
        let flags = zbus::fdo::RequestNameFlags::DO_NOT_QUEUE;
        match connection.request_name_with_flags(BUS_NAME, flags) {
            Ok(zbus::fdo::RequestNameReply::PrimaryOwner | zbus::fdo::RequestNameReply::AlreadyOwner) => {}
            Ok(_) => eprintln!("glide-keychain: another program already serves {BUS_NAME}; leaving it be"),
            Err(err) => eprintln!("glide-keychain: {BUS_NAME} was not claimed ({err})"),
        }
    } else {
        let _ = connection.release_name(BUS_NAME);
    }
}
