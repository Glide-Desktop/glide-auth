use glide_ipc::keychain::{Hidden, Request, Response};

use super::Daemon;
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

    pub fn import_one(&mut self, vault: &str, mut draft: glide_ipc::keychain::Draft) -> bool {
        draft.vault = vault.to_string();
        draft.item = None;
        matches!(self.handle(Request::Save { draft: Box::new(draft) }), Response::Saved { .. })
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
        Ok(data) => Response::Exported { data, count: records.len() as u32 },
        Err(error) => Response::Error { message: error.to_string() },
    }
}
