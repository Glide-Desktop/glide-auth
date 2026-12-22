use std::collections::HashSet;
use std::sync::Arc;

use zbus::fdo;
use zbus::zvariant::ObjectPath;

use super::session::SessionKey;
use super::{Error, Secrets, lock};

pub struct SessionObject {
    pub(super) secrets: Arc<Secrets>,
    pub(super) path: String,
}

#[zbus::interface(name = "org.freedesktop.Secret.Session")]
impl SessionObject {
    async fn close(&self, #[zbus(object_server)] server: &zbus::ObjectServer) {
        lock(&self.secrets.sessions).remove(&self.path);
        let _ = server.remove::<Self, _>(self.path.as_str()).await;
    }
}

impl Secrets {
    pub fn forget_owner(&self, server: &zbus::blocking::ObjectServer, owner: &str) {
        let paths = lock(&self.sessions).drop_owner(owner);
        for path in paths {
            let _ = server.remove::<SessionObject, _>(path.as_str());
        }
    }

    pub(super) fn check_session(&self, session: &ObjectPath<'_>) -> Result<Option<SessionKey>, Error> {
        lock(&self.sessions).key(session.as_str()).ok_or_else(|| Error::NoSession(format!("no session {session}")))
    }
}

pub(super) async fn live_names(connection: &zbus::Connection) -> Option<HashSet<String>> {
    let bus = fdo::DBusProxy::new(connection).await.ok()?;
    let names = bus.list_names().await.ok()?;
    Some(names.into_iter().map(|name| name.to_string()).collect())
}

pub(super) fn watch_clients(connection: &zbus::blocking::Connection, secrets: &Arc<Secrets>) -> zbus::Result<()> {
    let bus = zbus::blocking::fdo::DBusProxy::new(connection)?;
    let changes = bus.receive_name_owner_changed()?;
    let (connection, secrets) = (connection.clone(), Arc::clone(secrets));
    let spawned = std::thread::Builder::new().name("glide-secrets-clients".into()).spawn(move || {
        let _bus = bus;
        for change in changes {
            let Ok(args) = change.args() else {
                continue;
            };
            if args.new_owner().is_some() {
                continue;
            }
            if let zbus::names::BusName::Unique(owner) = args.name() {
                secrets.forget_owner(&connection.object_server(), owner.as_str());
            }
        }
    });
    if let Err(err) = spawned {
        eprintln!("glide-keychain: the Secret Service cannot tell when a client leaves ({err})");
    }
    Ok(())
}
