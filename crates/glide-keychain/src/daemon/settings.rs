use std::path::PathBuf;

use glide_ipc::keychain::LOCAL;

use super::Daemon;

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Settings {
    #[serde(default)]
    pub(super) default: String,
    #[serde(default)]
    pub(super) local_name: String,
    #[serde(default)]
    pub(super) keepass: Vec<crate::kdbx::Registered>,
}

impl Daemon {
    pub(super) fn store_settings(&self) {
        let Some(accounts) = &self.accounts else {
            return;
        };
        let local_name = self.provider(LOCAL).map(|local| local.name().to_string()).unwrap_or_default();
        let keepass = self.providers.iter().filter_map(|provider| provider.registration()).collect();
        let settings = Settings { default: self.default.clone(), local_name, keepass };
        if let Ok(bytes) = serde_json::to_vec_pretty(&settings) {
            if let Some(dir) = accounts.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = crate::vault::write_atomically(&settings_path(accounts), &bytes);
        }
    }
}

pub(super) fn settings_path(accounts: &std::path::Path) -> PathBuf {
    accounts.with_file_name("keychain-settings.json")
}
