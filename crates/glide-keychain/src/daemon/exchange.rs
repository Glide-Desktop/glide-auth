use glide_ipc::keychain::{Draft, Hidden, Response};

use super::Daemon;
use super::requests::failed;
use crate::provider::Record;

impl Daemon {
    #[must_use]
    pub fn export_records(&self, vault: Option<&str>) -> Vec<Record> {
        self.open_records()
            .filter(|(provider, record)| {
                record.deleted.is_none() && vault.is_none_or(|vault| provider.vault().id == vault)
            })
            .map(|(_, record)| record.clone())
            .collect()
    }

    pub fn import(&mut self, vault: &str, mut drafts: Vec<Draft>) -> Response {
        for draft in &mut drafts {
            draft.vault = vault.to_string();
            draft.item = None;
        }
        let now = self.now();
        let target = if vault.is_empty() { self.default.clone() } else { vault.to_string() };
        match self.provider_mut(&target).and_then(|provider| provider.save_all(&drafts, now)) {
            Ok(count) => Response::Imported { count: count as u32, skipped: (drafts.len() - count) as u32 },
            Err(fault) => failed(fault),
        }
    }
}

#[must_use]
pub fn import_failed(error: &crate::transfer::ImportError) -> Response {
    match error {
        crate::transfer::ImportError::NeedsPassword => Response::NeedsFilePassword,
        crate::transfer::ImportError::WrongPassword => Response::WrongPassword,
        other => Response::Error { message: other.to_string() },
    }
}

#[must_use]
pub fn export_response(records: &[Record], password: &Hidden) -> Response {
    if password.is_empty() {
        return Response::Error { message: "an export needs a file password".into() };
    }
    let borrowed: Vec<&Record> = records.iter().collect();
    match crate::transfer::export(&borrowed, password.expose()) {
        // The file keeps what it can of every item; the count tells how many are in it whole.
        Ok(data) => Response::Exported { data, count: records.iter().filter(|record| !record.partial).count() as u32 },
        Err(error) => Response::Error { message: error.to_string() },
    }
}
