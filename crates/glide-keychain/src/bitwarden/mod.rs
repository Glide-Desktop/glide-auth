pub mod api;
mod changes;
pub mod cipher;
pub mod crypto;
pub mod dates;
mod login;
mod provider;
mod remote;
mod sends;
pub mod session;
pub mod sync;
mod syncing;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod live;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde_json::Value;
use zeroize::Zeroizing;

use self::api::{ApiError, Client, Endpoints, Tokens, text};
use self::cipher::Keys;
use self::crypto::{CryptoError, Kdf, SymmetricKey};
use self::session::Session;
pub use self::sync::{Pending, StoredClash, SyncDone, SyncJob};
use crate::provider::{Fault, Record};

pub use login::LoginError;
pub use remote::{Remote, RemoteDone};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub server: String,
    pub email: String,
    pub kdf: Kdf,
    pub device: String,
    pub protected_key: String,
    #[serde(default)]
    pub refresh: Option<String>,
    #[serde(default)]
    pub remember: Option<String>,
    #[serde(default)]
    pub api_client: Option<String>,
    #[serde(default)]
    pub api_secret: Option<String>,
    #[serde(default)]
    pub cache: Option<Value>,
    #[serde(default)]
    pub synced_at: Option<u64>,
    #[serde(default)]
    pub queue: Vec<Pending>,
    #[serde(default)]
    pub clashes: Vec<StoredClash>,
}

struct Open {
    session: Session,
    keys: Keys,
    records: Vec<Record>,
    raw: HashMap<String, Value>,
    folders: HashMap<String, String>,
}

pub struct Bitwarden {
    path: PathBuf,
    account: Account,
    endpoints: Endpoints,
    open: Option<Open>,
    offline: bool,
    failure: Option<String>,
    syncing: bool,
    wanted: bool,
    attempted: u64,
}

impl std::fmt::Debug for Bitwarden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bitwarden")
            .field("id", &self.account.id)
            .field("server", &self.account.server)
            .field("unlocked", &self.open.is_some())
            .finish_non_exhaustive()
    }
}

impl From<CryptoError> for Fault {
    fn from(error: CryptoError) -> Self {
        Self::Failed(error.to_string())
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

impl Bitwarden {
    #[must_use]
    pub fn directory() -> Option<PathBuf> {
        glide_config::data_home().map(|dir| dir.join("glide").join("bitwarden"))
    }

    #[must_use]
    pub fn load_all(dir: &Path) -> Vec<Self> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut accounts: Vec<Self> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .filter_map(|path| {
                let account: Account = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
                Some(Self::from_account(path, account))
            })
            .collect();
        accounts.sort_by(|a, b| a.account.id.cmp(&b.account.id));
        accounts
    }

    fn from_account(path: PathBuf, account: Account) -> Self {
        let endpoints = Endpoints::for_server(&account.server);
        Self {
            path,
            account,
            endpoints,
            open: None,
            offline: false,
            failure: None,
            syncing: false,
            wanted: false,
            attempted: 0,
        }
    }

    #[must_use]
    pub const fn account(&self) -> &Account {
        &self.account
    }

    fn open_with(&mut self, user: SymmetricKey, hash: Zeroizing<String>, tokens: Option<Tokens>) {
        let session = Session::new(&self.account, user.clone(), hash, tokens);
        self.open = Some(Open {
            session,
            keys: Keys { user, orgs: HashMap::new(), owner: None },
            records: Vec::new(),
            raw: HashMap::new(),
            folders: HashMap::new(),
        });
    }

    fn save_account(&self) -> Result<(), Fault> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|err| Fault::Failed(err.to_string()))?;
        }
        let bytes = serde_json::to_vec_pretty(&self.account).map_err(|err| Fault::Failed(err.to_string()))?;
        crate::vault::write_atomically(&self.path, &bytes).map_err(|err| Fault::Failed(err.to_string()))
    }

    fn opened(&self) -> Result<&Open, Fault> {
        self.open.as_ref().ok_or(Fault::Locked)
    }

    fn opened_mut(&mut self) -> Result<&mut Open, Fault> {
        self.open.as_mut().ok_or(Fault::Locked)
    }

    fn with_session<T>(&mut self, work: impl FnOnce(&mut Session) -> Result<T, ApiError>) -> Result<T, ApiError> {
        let open = self.open.as_mut().ok_or(ApiError::Unauthorized)?;
        let result = work(&mut open.session);
        let refresh = open.session.sealed_refresh();
        if refresh != self.account.refresh {
            self.account.refresh = refresh;
            let _ = self.save_account();
        }
        result
    }

    fn call<T>(&mut self, now: u64, action: impl Fn(&Client, &str) -> Result<T, ApiError>) -> Result<T, ApiError> {
        self.with_session(|session| session.call(now, action))
    }

    fn note(&mut self, error: &ApiError) {
        match error {
            ApiError::Offline(_) => self.offline = true,
            other => self.failure = Some(other.to_string()),
        }
    }

    fn cache_put(&mut self, kind: &str, item: &Value) {
        let Some(cache) = self.account.cache.as_mut().and_then(Value::as_object_mut) else {
            return;
        };
        let entries = cache.entry(kind.to_string()).or_insert_with(|| Value::Array(Vec::new()));
        if let Some(entries) = entries.as_array_mut() {
            let id = text(item, "id");
            entries.retain(|known| text(known, "id") != id);
            entries.push(item.clone());
        }
    }

    fn cache_drop(&mut self, kind: &str, id: &str) {
        if let Some(entries) = self
            .account
            .cache
            .as_mut()
            .and_then(Value::as_object_mut)
            .and_then(|cache| cache.get_mut(kind))
            .and_then(Value::as_array_mut)
        {
            entries.retain(|known| text(known, "id") != Some(id));
        }
    }
}
