use std::path::Path;

use glide_ipc::keychain::{Login, TwoFactorMethod};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::api::{ApiError, Client, Endpoints, Tokens, text};
use super::crypto::{Kdf, SymmetricKey};
use super::session::device_form;
use super::{Account, Bitwarden, api, crypto};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    TwoFactor(Vec<TwoFactorMethod>),
    DeviceCode,
    WrongPassword,
    Failed(String),
}

impl Bitwarden {
    fn device_id(dir: &Path) -> Result<String, LoginError> {
        let path = dir.join("device-id");
        if let Ok(known) = std::fs::read_to_string(&path)
            && known.trim().len() == 36
        {
            return Ok(known.trim().to_string());
        }
        let failed = |err: &dyn std::fmt::Display| LoginError::Failed(err.to_string());
        let device = crypto::uuid_v4().map_err(|err| failed(&err))?;
        std::fs::create_dir_all(dir).map_err(|err| failed(&err))?;
        crate::vault::write_atomically(&path, device.as_bytes()).map_err(|err| failed(&err))?;
        Ok(device)
    }

    fn master(client: &Client, login: &Login) -> Result<(String, Kdf, Zeroizing<[u8; 32]>), LoginError> {
        let email = crypto::normalize_email(&login.email);
        let prelogin = client.prelogin(&email).map_err(login_error)?;
        let kdf = Kdf::from_prelogin(prelogin.kdf, prelogin.iterations, prelogin.memory, prelogin.parallelism)
            .map_err(|err| LoginError::Failed(err.to_string()))?;
        let master = crypto::master_key(login.password.expose().as_bytes(), &email, kdf)
            .map_err(|err| LoginError::Failed(err.to_string()))?;
        Ok((email, kdf, master))
    }

    pub fn send_login_email(dir: &Path, login: &Login) -> Result<(), LoginError> {
        let client = Client::new(Endpoints::for_server(&login.server));
        let (email, _, master) = Self::master(&client, login)?;
        let hash = Zeroizing::new(crypto::master_password_hash(&master, login.password.expose().as_bytes()));
        let body = json!({ "email": email, "masterPasswordHash": *hash, "deviceIdentifier": Self::device_id(dir)? });
        client.post_public("/two-factor/send-email-login", &body).map(drop).map_err(login_error)
    }

    pub fn login(dir: &Path, login: &Login, now: u64) -> Result<Self, LoginError> {
        let client = Client::new(Endpoints::for_server(&login.server));
        let (email, kdf, master) = Self::master(&client, login)?;
        let hash = Zeroizing::new(crypto::master_password_hash(&master, login.password.expose().as_bytes()));
        let fresh_id = || crypto::uuid_v4().map_err(|err| LoginError::Failed(err.to_string()));
        let device = Self::device_id(dir)?;
        let body = Self::grant(&client, &email, &hash, &device, login).map_err(login_error)?;
        let protected =
            text(&body, "Key").ok_or_else(|| LoginError::Failed("the server sent no account key".into()))?;
        let user = SymmetricKey::stretch(&master).decrypt_key(protected).map_err(|_| LoginError::WrongPassword)?;
        let tokens = Tokens::from_response(&body, now).ok_or_else(|| LoginError::Failed("no access token".into()))?;
        let seal = |value: &str| user.encrypt_text(value).ok();
        let id = format!("bw-{}", &fresh_id()?[..8]);
        let account = Account {
            id: id.clone(),
            name: if login.name.trim().is_empty() { "Bitwarden".into() } else { login.name.trim().to_string() },
            server: login.server.trim().trim_end_matches('/').to_string(),
            email,
            kdf,
            device,
            protected_key: protected.to_string(),
            refresh: Some(tokens.refresh.as_str()).filter(|token| !token.is_empty()).and_then(seal),
            remember: text(&body, "TwoFactorToken").and_then(seal),
            api_client: login.api_key.as_ref().map(|key| key.client_id.clone()),
            api_secret: login.api_key.as_ref().and_then(|key| seal(key.client_secret.expose())),
            cache: None,
            synced_at: None,
            revision: None,
            queue: Vec::new(),
            clashes: Vec::new(),
        };
        let mut provider = Self::from_account(dir.join(format!("{id}.json")), account);
        provider.open_with(user, hash, Some(tokens));
        let job =
            provider.prepare_sync(true, now).ok_or_else(|| LoginError::Failed("the vault did not open".into()))?;
        provider.apply_sync(job.run(now), now);
        if provider.account.cache.is_none() {
            let _ = std::fs::remove_file(&provider.path);
            return Err(LoginError::Failed(provider.failure.take().unwrap_or_else(|| "the vault did not sync".into())));
        }
        Ok(provider)
    }

    fn grant(client: &Client, email: &str, hash: &str, device: &str, login: &Login) -> Result<Value, ApiError> {
        let mut form = device_form(device);
        let provider;
        if let Some(key) = &login.api_key {
            form.extend([
                ("grant_type", "client_credentials"),
                ("scope", "api"),
                ("client_id", key.client_id.as_str()),
                ("client_secret", key.client_secret.expose()),
            ]);
            return client.token(&form, None);
        }
        form.extend([
            ("grant_type", "password"),
            ("scope", "api offline_access"),
            ("client_id", api::CLIENT_ID),
            ("username", email),
            ("password", hash),
        ]);
        if let Some(two) = &login.two_factor {
            provider = code_of(two.method).to_string();
            form.extend([
                ("twoFactorToken", two.code.as_str()),
                ("twoFactorProvider", provider.as_str()),
                ("twoFactorRemember", if two.remember { "1" } else { "0" }),
            ]);
        }
        if let Some(code) = &login.device_code {
            form.push(("newDeviceOtp", code.as_str()));
        }
        client.token(&form, Some(email))
    }
}

fn method_of(code: u8) -> Option<TwoFactorMethod> {
    match code {
        0 => Some(TwoFactorMethod::Authenticator),
        1 => Some(TwoFactorMethod::Email),
        2 | 6 => Some(TwoFactorMethod::Duo),
        3 => Some(TwoFactorMethod::Yubikey),
        7 => Some(TwoFactorMethod::WebAuthn),
        _ => None,
    }
}

const fn code_of(method: TwoFactorMethod) -> u8 {
    match method {
        TwoFactorMethod::Authenticator => 0,
        TwoFactorMethod::Email => 1,
        TwoFactorMethod::Duo => 2,
        TwoFactorMethod::Yubikey => 3,
        TwoFactorMethod::WebAuthn => 7,
    }
}

fn login_error(error: ApiError) -> LoginError {
    match error {
        ApiError::TwoFactor(codes) => {
            let mut methods: Vec<TwoFactorMethod> = codes.into_iter().filter_map(method_of).collect();
            methods.dedup();
            LoginError::TwoFactor(methods)
        }
        ApiError::DeviceVerification => LoginError::DeviceCode,
        ApiError::WrongPassword => LoginError::WrongPassword,
        other => LoginError::Failed(other.to_string()),
    }
}
