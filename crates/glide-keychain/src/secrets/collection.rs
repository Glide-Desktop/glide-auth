use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use zbus::object_server::SignalEmitter;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant};

use super::prompt::Pending;
use super::{COLLECTION, DEFAULT_ALIAS, Error, NONE, SecretValue, Secrets, item_path, not_supported, path};

const LABEL: &str = "org.freedesktop.Secret.Item.Label";
const ATTRIBUTES: &str = "org.freedesktop.Secret.Item.Attributes";

pub struct CollectionObject {
    pub(super) secrets: Arc<Secrets>,
}

#[allow(clippy::unused_self, clippy::needless_pass_by_value)] // The Secret Service spec fixes these D-Bus signatures, and zbus methods take &self and owned arguments
#[zbus::interface(name = "org.freedesktop.Secret.Collection")]
impl CollectionObject {
    fn delete(&self) -> Result<OwnedObjectPath, Error> {
        Err(not_supported("the login collection cannot be deleted"))
    }

    async fn search_items(
        &self, attributes: HashMap<String, String>, #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> Vec<OwnedObjectPath> {
        self.secrets.sync_objects(server).await;
        let wanted = attributes.into_iter().collect();
        let (unlocked, locked) = self.secrets.off(move |secrets| secrets.search(&wanted)).await;
        unlocked.into_iter().chain(locked).collect()
    }

    async fn create_item(
        &self, properties: HashMap<String, OwnedVariant>, secret: SecretValue, replace: bool,
        #[zbus(object_server)] server: &zbus::ObjectServer, #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), Error> {
        let value = self.secrets.incoming(&secret)?;
        let pending = Pending::Create {
            label: label_of(&properties),
            attributes: attributes_of(&properties),
            secret: value,
            content_type: secret.3,
            replace,
        };
        if !self.secrets.off(Secrets::unlocked).await {
            return Ok((path(NONE), self.secrets.prompt(pending, connection).await));
        }
        let (id, created) = self.secrets.off(move |secrets| secrets.create(&pending)).await?;
        self.secrets.sync_objects(server).await;
        let change = if created { Change::Created } else { Change::Changed };
        let _ = collection_signal(connection, change, id).await;
        Ok((item_path(id), path(NONE)))
    }

    #[zbus(property)]
    async fn items(&self, #[zbus(object_server)] server: &zbus::ObjectServer) -> Vec<OwnedObjectPath> {
        self.secrets.sync_objects(server).await;
        self.secrets.off(Secrets::known_ids).await.into_iter().map(item_path).collect()
    }

    #[zbus(property)]
    fn label(&self) -> String {
        "Glide".to_string()
    }

    #[zbus(property)]
    async fn locked(&self) -> bool {
        !self.secrets.off(Secrets::unlocked).await
    }

    #[zbus(property)]
    fn created(&self) -> u64 {
        0
    }

    #[zbus(property)]
    async fn modified(&self) -> u64 {
        let latest = |secrets: &Secrets| secrets.with_items(|items| items.iter().map(|item| item.modified).max());
        self.secrets.off(latest).await.flatten().unwrap_or(0)
    }

    #[zbus(signal)]
    async fn item_created(emitter: &SignalEmitter<'_>, item: ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_deleted(emitter: &SignalEmitter<'_>, item: ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_changed(emitter: &SignalEmitter<'_>, item: ObjectPath<'_>) -> zbus::Result<()>;
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Change {
    Created,
    Changed,
    Deleted,
}

pub(super) async fn collection_signal(connection: &zbus::Connection, change: Change, id: u64) -> zbus::Result<()> {
    let item = item_path(id);
    for at in [COLLECTION, DEFAULT_ALIAS] {
        let emitter = SignalEmitter::new(connection, at)?;
        match change {
            Change::Created => CollectionObject::item_created(&emitter, item.as_ref()).await?,
            Change::Changed => CollectionObject::item_changed(&emitter, item.as_ref()).await?,
            Change::Deleted => CollectionObject::item_deleted(&emitter, item.as_ref()).await?,
        }
    }
    Ok(())
}

fn attributes_of(properties: &HashMap<String, OwnedVariant>) -> BTreeMap<String, String> {
    properties
        .get(ATTRIBUTES)
        .and_then(|value| value.try_clone().ok())
        .and_then(|value| HashMap::<String, String>::try_from(value).ok())
        .map(|map| map.into_iter().collect())
        .unwrap_or_default()
}

fn label_of(properties: &HashMap<String, OwnedVariant>) -> String {
    properties
        .get(LABEL)
        .and_then(|value| value.try_clone().ok())
        .and_then(|value| String::try_from(value).ok())
        .unwrap_or_default()
}
