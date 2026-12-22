use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use zbus::fdo;
use zbus::zvariant::{ObjectPath, OwnedObjectPath};

use super::collection::{Change, collection_signal};
use super::{Error, GENERIC, NONE, SecretValue, Secrets, now, path};
use crate::vault::Item;

pub struct ItemObject {
    pub(super) secrets: Arc<Secrets>,
    pub(super) id: u64,
}

#[allow(clippy::unused_self, clippy::needless_pass_by_value)] // The Secret Service spec fixes these D-Bus signatures, and zbus methods take &self and owned arguments
#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl ItemObject {
    async fn delete(
        &self, #[zbus(object_server)] server: &zbus::ObjectServer, #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<OwnedObjectPath, Error> {
        let id = self.id;
        self.secrets
            .off(move |secrets| {
                secrets.item(id)?;
                secrets.edit(|items, _| items.retain(|item| item.id != id))
            })
            .await?;
        self.secrets.sync_objects(server).await;
        let _ = collection_signal(connection, Change::Deleted, id).await;
        Ok(path(NONE))
    }

    async fn get_secret(&self, session: ObjectPath<'_>) -> Result<(SecretValue,), Error> {
        let key = self.secrets.check_session(&session)?;
        let item = self.current().await?;
        Secrets::secret_of(&item, &session, key.as_ref()).map(|secret| (secret,))
    }

    async fn set_secret(
        &self, secret: SecretValue, #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(), Error> {
        let value = self.secrets.incoming(&secret)?;
        let (id, at) = (self.id, now());
        let content_type = secret.3;
        let found = self
            .secrets
            .off(move |secrets| {
                let mut found = false;
                secrets
                    .edit(|items, _| {
                        if let Some(item) = items.iter_mut().find(|item| item.id == id) {
                            item.secret = value.clone();
                            item.content_type.clone_from(&content_type);
                            item.modified = at;
                            found = true;
                        }
                    })
                    .map(|()| found)
            })
            .await?;
        if !found {
            return Err(Error::NoSuchObject(format!("no item {id}")));
        }
        let _ = collection_signal(connection, Change::Changed, id).await;
        Ok(())
    }

    #[zbus(property)]
    async fn locked(&self) -> bool {
        !self.secrets.off(Secrets::unlocked).await
    }

    #[zbus(property)]
    async fn attributes(&self) -> HashMap<String, String> {
        self.current().await.map(|item| item.attributes.into_iter().collect()).unwrap_or_default()
    }

    #[zbus(property)]
    async fn set_attributes(&mut self, attributes: HashMap<String, String>) -> fdo::Result<()> {
        let (id, at) = (self.id, now());
        let attributes: BTreeMap<String, String> = attributes.into_iter().collect();
        self.secrets
            .off(move |secrets| {
                secrets.edit(|items, _| {
                    if let Some(item) = items.iter_mut().find(|item| item.id == id) {
                        item.attributes.clone_from(&attributes);
                        item.modified = at;
                    }
                })
            })
            .await
            .map_err(|err| fdo::Error::Failed(err.to_string()))
    }

    #[zbus(property)]
    async fn label(&self) -> String {
        self.current().await.map(|item| item.label).unwrap_or_default()
    }

    #[zbus(property)]
    async fn set_label(&mut self, label: String) -> fdo::Result<()> {
        let (id, at) = (self.id, now());
        let found = self
            .secrets
            .off(move |secrets| {
                let mut found = false;
                secrets
                    .edit(|items, _| {
                        if let Some(item) = items.iter_mut().find(|item| item.id == id) {
                            item.label.clone_from(&label);
                            item.modified = at;
                            found = true;
                        }
                    })
                    .map(|()| found)
            })
            .await
            .map_err(|err| fdo::Error::Failed(err.to_string()))?;
        if found { Ok(()) } else { Err(fdo::Error::UnknownObject(format!("no item {id}"))) }
    }

    #[zbus(property, name = "Type")]
    async fn kind(&self) -> String {
        self.current()
            .await
            .ok()
            .and_then(|item| item.attributes.get("xdg:schema").cloned())
            .unwrap_or_else(|| GENERIC.to_string())
    }

    #[zbus(property)]
    async fn created(&self) -> u64 {
        self.current().await.map_or(0, |item| item.created)
    }

    #[zbus(property)]
    async fn modified(&self) -> u64 {
        self.current().await.map_or(0, |item| item.modified)
    }
}

impl ItemObject {
    async fn current(&self) -> Result<Item, Error> {
        let id = self.id;
        self.secrets.off(move |secrets| secrets.item(id)).await
    }
}
