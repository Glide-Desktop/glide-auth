mod accounts;
mod exchange;
mod keyring;
mod records;
mod report;
mod requests;
mod settings;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use glide_ipc::keychain::{LOCAL, Vault};

use crate::bitwarden::Bitwarden;
use crate::local::Local;
use crate::login::LoginKeyring;
use crate::provider::{Fault, Provider};
use crate::vault::Params;

pub use accounts::login_failed;
pub use exchange::{export_response, import_failed};
use keyring::Login;
pub(crate) use records::record_detail;
pub(crate) use requests::failed;
pub use requests::mutates;
use settings::{Settings, settings_path};

pub const LOCAL_NAME: &str = "Особисте";

#[must_use]
pub fn default_path() -> Option<PathBuf> {
    glide_config::data_home().map(|dir| dir.join("glide").join("keychain"))
}

pub struct Daemon {
    providers: Vec<Box<dyn Provider>>,
    default: String,
    clock: fn() -> u64,
    accounts: Option<PathBuf>,
    leaks: crate::leaks::Leaks,
    login: Option<Login>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Daemon").field("vaults", &self.providers.len()).finish_non_exhaustive()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

impl Daemon {
    #[must_use]
    pub fn new(path: PathBuf, params: Params) -> Self {
        let accounts = path.with_file_name("bitwarden");
        Self::with_accounts(path, params, accounts)
    }

    #[must_use]
    pub fn with_accounts(path: PathBuf, params: Params, accounts: PathBuf) -> Self {
        let settings: Settings = std::fs::read(settings_path(&accounts))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let name = if settings.local_name.trim().is_empty() { LOCAL_NAME } else { settings.local_name.as_str() };
        let login = path.parent().zip(crate::login::current_user()).map(|(dir, (user, uid))| Login {
            keyring: LoginKeyring::load(dir),
            user,
            uid,
            runtime: None,
            handed_off: false,
        });
        let mut providers: Vec<Box<dyn Provider>> = vec![Box::new(Local::new(path, params, name))];
        for account in Bitwarden::load_all(&accounts) {
            providers.push(Box::new(account));
        }
        for registered in settings.keepass.iter().cloned() {
            providers.push(Box::new(crate::kdbx::KeePass::new(registered)));
        }
        let mut daemon = Self::with_providers(providers);
        daemon.accounts = Some(accounts);
        daemon.login = login;
        if daemon.index(&settings.default).is_ok() {
            daemon.default = settings.default;
        }
        daemon
    }

    #[must_use]
    pub fn with_providers(providers: Vec<Box<dyn Provider>>) -> Self {
        Self {
            providers,
            default: LOCAL.into(),
            clock: now,
            accounts: None,
            leaks: crate::leaks::Leaks::default(),
            login: None,
        }
    }

    #[must_use]
    pub fn accounts_dir(&self) -> Option<PathBuf> {
        self.accounts.clone()
    }

    #[must_use]
    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    #[must_use]
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn add(&mut self, provider: Box<dyn Provider>) {
        self.providers.push(provider);
    }

    fn index(&self, vault: &str) -> Result<usize, Fault> {
        self.providers.iter().position(|provider| provider.vault().id == vault).ok_or(Fault::NotFound)
    }

    fn provider(&self, vault: &str) -> Result<&dyn Provider, Fault> {
        Ok(self.providers[self.index(vault)?].as_ref())
    }

    fn provider_mut(&mut self, vault: &str) -> Result<&mut Box<dyn Provider>, Fault> {
        let index = self.index(vault)?;
        Ok(&mut self.providers[index])
    }
}

impl Daemon {
    #[must_use]
    pub fn vaults(&self) -> Vec<Vault> {
        self.providers.iter().map(|provider| provider.vault()).collect()
    }
}
