use glide_ipc::keychain::{Folder, LOCAL, LOGIN, Request, Response};

use super::Daemon;
use crate::provider::Fault;

impl Daemon {
    pub fn handle(&mut self, request: Request) -> Response {
        match request {
            Request::Status => Response::Status {
                exists: self.providers.iter().any(|provider| provider.exists()),
                unlocked: self.providers.iter().any(|provider| provider.unlocked()),
            },
            Request::Vaults => {
                self.providers.iter_mut().for_each(|provider| provider.follow_file());
                Response::Vaults { list: self.vaults(), default: self.default.clone() }
            }
            Request::Create { password } => done(self.provider_mut(LOCAL).and_then(|local| local.create(&password))),
            Request::Unlock { vault, password } if vault == LOGIN => self.unlock_login(&password, false),
            Request::Unlock { vault, password } => {
                let response = done(self.provider_mut(&vault).and_then(|p| p.unlock(&password)));
                if vault == LOCAL && response == Response::Done {
                    self.migrate_app_secrets();
                }
                response
            }
            Request::LoginPassword { password } => self.unlock_login(&password, true),
            Request::Lock { vault: Some(vault) } => done(self.provider_mut(&vault).map(|provider| provider.lock())),
            Request::Lock { vault: None } => {
                for provider in &mut self.providers {
                    provider.lock();
                }
                Response::Done
            }
            Request::RequestUnlock { .. } | Request::PromptClosed => Response::Done,
            Request::ChangePassword { vault, old, new } => {
                done(self.provider_mut(&vault).and_then(|provider| provider.change_password(&old, &new)))
            }
            Request::Items => Response::Items { list: self.items() },
            Request::Item { item } => {
                self.detail(&item).map_or_else(failed, |detail| Response::Item { detail: Box::new(detail) })
            }
            Request::Secret { item, secret } => {
                self.secret(&item, &secret).map_or_else(failed, |secret| Response::Secret { secret })
            }
            Request::Totp { item } => self.code(&item).map_or_else(failed, |code| Response::Code { code }),
            Request::Save { draft } => self.save(&draft).map_or_else(failed, |item| Response::Saved { item }),
            Request::Trash { item } => {
                let at = (self.clock)();
                done(self.provider_mut(&item.vault).and_then(|provider| provider.trash(&item.id, at)))
            }
            Request::Restore { item } => {
                done(self.provider_mut(&item.vault).and_then(|provider| provider.restore(&item.id)))
            }
            Request::Purge { item } => {
                done(self.provider_mut(&item.vault).and_then(|provider| provider.purge(&item.id)))
            }
            Request::Folders => Response::Folders {
                list: self
                    .providers
                    .iter()
                    .filter_map(|provider| {
                        let vault = provider.id().to_string();
                        provider.folders().ok().map(|folders| (vault, folders))
                    })
                    .flat_map(|(vault, folders)| {
                        folders.into_iter().map(move |name| Folder { vault: vault.clone(), id: name.clone(), name })
                    })
                    .collect(),
            },
            Request::Candidates { program, app_id } => {
                Response::Candidates { list: self.candidates(program.as_deref(), app_id.as_deref()) }
            }
            Request::Search { query, limit } => Response::Candidates { list: self.search(&query, limit) },
            Request::Report => Response::Report { report: self.report() },
            other => self.accounts(other),
        }
    }
}

pub(crate) fn failed(fault: Fault) -> Response {
    match fault {
        Fault::Locked => Response::Locked,
        Fault::WrongPassword => Response::WrongPassword,
        Fault::Unsupported => Response::Unsupported,
        other => Response::Error { message: other.to_string() },
    }
}

pub(super) fn done(result: Result<(), Fault>) -> Response {
    result.map_or_else(failed, |()| Response::Done)
}

#[must_use]
pub fn mutates(request: &Request) -> bool {
    matches!(
        request,
        Request::Create { .. }
            | Request::Unlock { .. }
            | Request::Lock { .. }
            | Request::ChangePassword { .. }
            | Request::Save { .. }
            | Request::Trash { .. }
            | Request::Restore { .. }
            | Request::Purge { .. }
            | Request::AddBitwarden { .. }
            | Request::AddKeePass { .. }
            | Request::CheckLeaks
            | Request::Import { .. }
            | Request::RemoveVault { .. }
            | Request::RenameVault { .. }
            | Request::SetDefault { .. }
            | Request::Sync { .. }
            | Request::Resolve { .. }
            | Request::CreateSend { .. }
            | Request::EditSend { .. }
            | Request::DisableSend { .. }
            | Request::DeleteSend { .. }
    )
}
