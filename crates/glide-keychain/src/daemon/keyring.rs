use std::path::PathBuf;

use glide_ipc::keychain::{Hidden, LOCAL, Response};

use super::Daemon;
use super::requests::done;
use crate::login::LoginKeyring;
use crate::provider::Fault;

pub(super) struct Login {
    pub(super) keyring: LoginKeyring,
    pub(super) user: String,
    pub(super) uid: u32,
    pub(super) runtime: Option<PathBuf>,
    pub(super) handed_off: bool,
}

impl Daemon {
    #[must_use]
    pub fn app_secrets_unlocked(&self) -> bool {
        self.login.as_ref().is_some_and(|login| login.keyring.unlocked())
    }

    pub fn app_secrets(&self) -> Result<Vec<crate::vault::Item>, Fault> {
        Ok(self.login.as_ref().ok_or(Fault::Unsupported)?.keyring.items()?.to_vec())
    }

    pub fn edit_app_secrets(
        &mut self, edit: &mut dyn FnMut(&mut Vec<crate::vault::Item>, &mut u64),
    ) -> Result<(), Fault> {
        self.login.as_mut().ok_or(Fault::Unsupported)?.keyring.edit(edit)
    }

    pub(super) fn unlock_login(&mut self, password: &Hidden, verified: bool) -> Response {
        let Some(login) = self.login.as_mut() else {
            return Response::Unsupported;
        };
        if verified && !login.handed_off && login.keyring.guard() != crate::login::Guard::Login {
            return Response::Done;
        }
        let Some(wrapping) = glide_login_key::wrapping_key(password.expose().as_bytes(), &login.user, login.uid) else {
            return Response::Error { message: "the login password could not be stretched".into() };
        };
        let result = login.keyring.offer(&wrapping, verified);
        self.migrate_app_secrets();
        done(result)
    }

    pub fn watch_login_handoff(&mut self, runtime: PathBuf) {
        if let Some(login) = self.login.as_mut() {
            login.runtime = Some(runtime);
        }
        self.take_login_handoff();
    }

    pub fn take_login_handoff(&mut self) {
        let Some(login) = self.login.as_mut() else {
            return;
        };
        let Some(runtime) = login.runtime.clone() else {
            return;
        };
        if !login.handed_off
            && let Ok(bytes) = std::fs::read(runtime.join(glide_login_key::KEY_FILE)).map(zeroize::Zeroizing::new)
            && let Some(wrapping) = glide_login_key::key_from(&bytes)
        {
            login.handed_off = true;
            if let Err(fault) = login.keyring.offer(&wrapping, true) {
                eprintln!(
                    "glide-keychain: the login password from this session did not open the login keyring ({fault})"
                );
            }
        }
        if let Some(bytes) = take_file(&runtime.join(glide_login_key::REKEY_FILE))
            && let Some((old, new)) = glide_login_key::rekey_from(&bytes)
        {
            match login.keyring.rekey(&old, &new) {
                Ok(()) => {
                    let _ = std::fs::remove_file(runtime.join(glide_login_key::KEY_FILE));
                }
                Err(fault) => {
                    eprintln!("glide-keychain: the login keyring did not follow the password change ({fault})");
                }
            }
        }
        self.migrate_app_secrets();
    }

    pub(super) fn migrate_app_secrets(&mut self) {
        let Ok(old) = self.provider(LOCAL).and_then(|local| local.app_secrets().map(<[_]>::to_vec)) else {
            return;
        };
        if old.is_empty() || !self.app_secrets_unlocked() {
            return;
        }
        let mut skipped: Vec<u64> = Vec::new();
        let moved = self.edit_app_secrets(&mut |items, next| {
            for item in &old {
                if items.iter().any(|known| known.attributes == item.attributes) {
                    skipped.push(item.id);
                    continue;
                }
                *next += 1;
                items.push(crate::vault::Item { id: *next, ..item.clone() });
            }
        });
        match moved {
            Ok(()) => {
                if !skipped.is_empty() {
                    eprintln!(
                        "glide-keychain: {} program secrets stay in the local vault, the keyring holds others with the same attributes",
                        skipped.len()
                    );
                }
                let cleared = self.provider_mut(LOCAL).and_then(|local| {
                    local.edit_app_secrets(&mut |items, _| items.retain(|item| skipped.contains(&item.id)))
                });
                if let Err(fault) = cleared {
                    eprintln!("glide-keychain: program secrets were copied but stay in the local vault too ({fault})");
                }
            }
            Err(fault) => eprintln!("glide-keychain: program secrets stay in the local vault ({fault})"),
        }
    }
}

fn take_file(path: &std::path::Path) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let bytes = zeroize::Zeroizing::new(std::fs::read(path).ok()?);
    let _ = std::fs::remove_file(path);
    Some(bytes)
}
