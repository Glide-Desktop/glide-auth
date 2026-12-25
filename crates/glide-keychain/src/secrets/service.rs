use std::collections::HashMap;
use std::sync::Arc;

use zbus::fdo;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant};

use super::clients::live_names;
use super::prompt::Pending;
use super::session::SessionKey;
use super::{
    COLLECTION, Error, NONE, SecretValue, Secrets, SessionObject, item_id, lock, not_supported, path, session,
};

pub struct ServiceObject {
    pub(super) secrets: Arc<Secrets>,
}

#[allow(clippy::unused_self, clippy::needless_pass_by_value)] // The Secret Service spec fixes these D-Bus signatures, and zbus methods take &self and owned arguments
#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl ServiceObject {
    async fn open_session(
        &self, algorithm: &str, input: OwnedVariant, #[zbus(object_server)] server: &zbus::ObjectServer,
        #[zbus(header)] header: zbus::message::Header<'_>, #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(OwnedVariant, OwnedObjectPath), Error> {
        let (output, key): (OwnedVariant, Option<SessionKey>) = match algorithm {
            session::PLAIN => (Variant::from("").try_into().expect("s is owned"), None),
            session::DH => {
                let peer = Vec::<u8>::try_from(input).map_err(|_| {
                    Error::ZBus(zbus::Error::FDO(Box::new(fdo::Error::InvalidArgs("expected ay".into()))))
                })?;
                let (public, key) = session::agree(&peer).ok_or_else(|| {
                    Error::ZBus(zbus::Error::FDO(Box::new(fdo::Error::InvalidArgs("bad public key".into()))))
                })?;
                (Variant::from(public).try_into().expect("ay is owned"), Some(key))
            }
            _ => return Err(not_supported("the algorithm is not offered")),
        };
        let owner = header.sender().map(ToString::to_string);
        let session = self.secrets.new_path("session");
        let crowded = {
            let mut sessions = lock(&self.secrets.sessions);
            sessions.insert(session.clone(), key, owner);
            sessions.over_limit()
        };
        let evicted = if crowded {
            let names = live_names(connection).await;
            let alive = |owner: &str| names.as_ref().is_none_or(|names| names.contains(owner));
            lock(&self.secrets.sessions).evict(alive)
        } else {
            None
        };
        if let Some(gone) = &evicted {
            let _ = server.remove::<SessionObject, _>(gone.as_str()).await;
        }
        if evicted.as_deref() != Some(session.as_str()) {
            let _ = server
                .at(session.as_str(), SessionObject { secrets: Arc::clone(&self.secrets), path: session.clone() })
                .await;
        }
        Ok((output, path(&session)))
    }

    fn create_collection(
        &self, properties: HashMap<String, OwnedVariant>, alias: &str,
    ) -> (OwnedObjectPath, OwnedObjectPath) {
        let _ = (properties, alias);
        (path(COLLECTION), path(NONE))
    }

    async fn search_items(
        &self, attributes: HashMap<String, String>, #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        self.secrets.sync_objects(server).await;
        let wanted = attributes.into_iter().collect();
        self.secrets.off(move |secrets| secrets.search(&wanted)).await
    }

    async fn unlock(
        &self, objects: Vec<OwnedObjectPath>, #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        if self.secrets.off(Secrets::unlocked).await {
            return Ok((objects, path(NONE)));
        }
        let prompt = self.secrets.prompt(Pending::Unlock(objects), connection).await;
        Ok((Vec::new(), prompt))
    }

    fn lock(&self, objects: Vec<OwnedObjectPath>) -> (Vec<OwnedObjectPath>, OwnedObjectPath) {
        let _ = objects;
        (Vec::new(), path(NONE))
    }

    async fn get_secrets(
        &self, items: Vec<OwnedObjectPath>, session: ObjectPath<'_>,
    ) -> Result<HashMap<OwnedObjectPath, SecretValue>, Error> {
        let key = self.secrets.check_session(&session)?;
        let wanted: HashMap<u64, OwnedObjectPath> =
            items.into_iter().filter_map(|object| Some((item_id(object.as_str())?, object))).collect();
        let session = session.to_owned();
        self.secrets
            .off(move |secrets| {
                secrets.with_items(|items| {
                    items
                        .iter()
                        .filter_map(|item| Some((wanted.get(&item.id)?.clone(), item)))
                        .map(|(object, item)| Ok((object, Secrets::secret_of(item, &session, key.as_ref())?)))
                        .collect()
                })
            })
            .await
            .ok_or_else(|| Error::IsLocked("the keychain is locked".into()))?
    }

    fn read_alias(&self, name: &str) -> OwnedObjectPath {
        if matches!(name, "default" | "login") { path(COLLECTION) } else { path(NONE) }
    }

    fn set_alias(&self, name: &str, collection: ObjectPath<'_>) {
        let _ = (name, collection);
    }

    #[zbus(property)]
    fn collections(&self) -> Vec<OwnedObjectPath> {
        vec![path(COLLECTION)]
    }
}
