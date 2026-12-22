use std::path::PathBuf;

use glide_ipc::keychain::{Hidden, LOCAL, Request, Response};

use super::requests::done;
use super::{Daemon, export_response, failed, import_failed};
use crate::bitwarden::{Bitwarden, LoginError, SyncDone, SyncJob};
use crate::provider::{Fault, Provider};

impl Daemon {
    pub fn adopt_bitwarden(&mut self, mut account: Bitwarden) -> Response {
        let vault = account.vault().id;
        let mut was_default = false;
        if let Some(existing) = self.providers.iter().position(|provider| {
            let known = provider.vault();
            known.kind == glide_ipc::keychain::VaultKind::Bitwarden
                && known.account == account.account().email
                && known.server == account.vault().server
        }) {
            if let Some(offline) = self.providers[existing].take_offline() {
                account.inherit_offline(offline);
            }
            let _ = self.providers[existing].forget();
            was_default = self.providers.remove(existing).vault().id == self.default;
        }
        self.providers.push(Box::new(account));
        if was_default {
            self.default.clone_from(&vault);
            self.store_settings();
        }
        Response::VaultAdded { vault }
    }

    fn add_keepass(&mut self, path: &str, password: &Hidden, name: &str) -> Response {
        let path = if path.starts_with("file://") {
            let Some(path) = glide_config::uri::local_path(path) else {
                return Response::Error { message: "the KeePass file is not on this computer".into() };
            };
            path
        } else {
            PathBuf::from(path.trim())
        };
        if !path.is_absolute() {
            return Response::Error { message: "the KeePass file needs a full path".into() };
        }
        if let Some(known) = self
            .providers
            .iter()
            .position(|provider| provider.registration().is_some_and(|registered| registered.path == path))
        {
            let vault = self.providers[known].vault().id;
            return self.providers[known].unlock(password).map_or_else(failed, |()| Response::VaultAdded { vault });
        }
        let number = (1..=self.providers.len() + 1)
            .find(|number| self.index(&format!("keepass-{number}")).is_err())
            .unwrap_or(self.providers.len() + 1);
        let name = match name.trim() {
            "" => path.file_stem().map_or_else(|| "KeePass".to_string(), |stem| stem.to_string_lossy().into_owned()),
            name => name.to_string(),
        };
        let id = format!("keepass-{number}");
        let mut vault = crate::kdbx::KeePass::new(crate::kdbx::Registered { id: id.clone(), name, path });
        if let Err(fault) = vault.unlock(password) {
            return failed(fault);
        }
        self.providers.push(Box::new(vault));
        self.store_settings();
        Response::VaultAdded { vault: id }
    }

    fn add_bitwarden(&mut self, login: &glide_ipc::keychain::Login) -> Response {
        let Some(dir) = self.accounts.clone() else {
            return Response::Unsupported;
        };
        match Bitwarden::login(&dir, login, (self.clock)()) {
            Ok(account) => self.adopt_bitwarden(account),
            Err(error) => login_failed(error),
        }
    }

    pub fn sync_jobs(&mut self, force: bool) -> Vec<(String, SyncJob)> {
        let now = (self.clock)();
        self.providers
            .iter_mut()
            .filter_map(|provider| provider.begin_sync(force, now).map(|job| (provider.vault().id, job)))
            .collect()
    }

    pub fn finish_sync(&mut self, vault: &str, done: SyncDone) {
        let now = (self.clock)();
        if let Ok(provider) = self.provider_mut(vault) {
            provider.finish_sync(done, now);
        }
    }

    pub(super) fn accounts(&mut self, request: Request) -> Response {
        match request {
            Request::AddBitwarden { login } => self.add_bitwarden(&login),
            Request::AddKeePass { path, password, name } => self.add_keepass(&path, &password, &name),
            Request::CheckLeaks => self.check_leaks(),
            Request::Import { vault, contents, password, binary } => {
                match crate::transfer::parse_file(contents.expose(), binary, password.as_ref().map(Hidden::expose)) {
                    Ok(drafts) => {
                        let total = drafts.len() as u32;
                        let mut count = 0;
                        for draft in drafts {
                            count += u32::from(self.import_one(&vault, draft));
                        }
                        Response::Imported { count, skipped: total - count }
                    }
                    Err(error) => import_failed(&error),
                }
            }
            Request::Export { vault, password } => {
                let records = self.export_records(vault.as_deref());
                export_response(&records, &password)
            }
            Request::SendLoginEmail { login } => match self.accounts.clone() {
                Some(dir) => Bitwarden::send_login_email(&dir, &login).map_or_else(login_failed, |()| Response::Done),
                None => Response::Unsupported,
            },
            Request::RenameVault { vault, name } => {
                let result = self.provider_mut(&vault).map(|provider| provider.rename(name.trim()));
                self.store_settings();
                done(result)
            }
            Request::SetDefault { vault } => match self.index(&vault) {
                Ok(_) => {
                    self.default = vault;
                    self.store_settings();
                    Response::Done
                }
                Err(fault) => failed(fault),
            },
            Request::Sync { vault } => {
                let mut result = Ok(());
                for provider in &mut self.providers {
                    if vault.as_ref().is_none_or(|vault| &provider.vault().id == vault) && provider.unlocked() {
                        result = result.and(provider.sync());
                    }
                }
                done(result)
            }
            Request::Conflicts => {
                Response::Conflicts { list: self.providers.iter().flat_map(|provider| provider.conflicts()).collect() }
            }
            Request::Sends => {
                let mut list = Vec::new();
                for provider in &self.providers {
                    if let Ok(sends) = provider.sends() {
                        list.extend(sends);
                    }
                }
                Response::Sends { list }
            }
            Request::SendText { vault, id } => self
                .provider_mut(&vault)
                .and_then(|provider| provider.send_text(&id))
                .map_or_else(failed, |secret| Response::Secret { secret }),
            request @ (Request::Resolve { .. }
            | Request::CreateSend { .. }
            | Request::EditSend { .. }
            | Request::DisableSend { .. }
            | Request::DeleteSend { .. }) => match self.begin_remote(&request) {
                Ok((vault, remote)) => self.finish_remote(&vault, remote.run()),
                Err(fault) => failed(fault),
            },
            Request::RemoveVault { vault } => {
                if vault == LOCAL {
                    return Response::Unsupported;
                }
                match self.index(&vault) {
                    Ok(index) => {
                        let result = self.providers[index].forget();
                        self.providers.remove(index);
                        if self.default == vault {
                            self.default = LOCAL.into();
                        }
                        self.store_settings();
                        done(result)
                    }
                    Err(fault) => failed(fault),
                }
            }
            _ => Response::Unsupported,
        }
    }

    /// Starts a request whose server calls `Service` runs without holding the daemon lock.
    pub fn begin_remote(&mut self, request: &Request) -> Result<(String, crate::bitwarden::Remote), Fault> {
        let vault = match request {
            Request::Resolve { item, .. } => &item.vault,
            Request::CreateSend { draft } | Request::EditSend { draft, .. } => &draft.vault,
            Request::DisableSend { vault, .. } | Request::DeleteSend { vault, .. } => vault,
            _ => return Err(Fault::Unsupported),
        }
        .clone();
        let remote = self.provider_mut(&vault)?.begin_remote(request)?;
        Ok((vault, remote))
    }

    pub fn finish_remote(&mut self, vault: &str, done: crate::bitwarden::RemoteDone) -> Response {
        match self.provider_mut(vault).and_then(|provider| provider.finish_remote(done)) {
            Ok(Some(send)) => Response::SendCreated { send: Box::new(send) },
            Ok(None) => Response::Done,
            Err(fault) => failed(fault),
        }
    }
}

#[must_use]
pub fn login_failed(error: LoginError) -> Response {
    match error {
        LoginError::TwoFactor(methods) => Response::NeedsTwoFactor { methods },
        LoginError::DeviceCode => Response::NeedsDeviceCode,
        LoginError::WrongPassword => Response::WrongPassword,
        LoginError::Failed(message) => Response::Error { message },
    }
}
