//! Files and values written by earlier releases must stay readable whatever the crypto crates become.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use glide_keychain::bitwarden::crypto::{self, Kdf, PrivateKey, SymmetricKey};

#[test]
fn a_local_vault_from_0_2_2_opens() {
    let (contents, _) = glide_keychain::vault::open(include_bytes!("fixtures/local.vault"), b"open sesame").unwrap();
    assert_eq!((contents.items[0].label.as_str(), contents.items[0].secret.expose()), ("Telegram", &b"hunter2"[..]));
}

#[test]
fn keepass_databases_from_0_2_2_open() {
    for file in [&include_bytes!("fixtures/aes.kdbx")[..], include_bytes!("fixtures/argon2.kdbx")] {
        let drafts = glide_keychain::kdbx::parse(file, Some("door")).unwrap();
        assert_eq!((drafts[0].name.as_str(), drafts[0].username.as_str()), ("GitHub", "artem"));
        assert_eq!(drafts[0].password.as_ref().unwrap().expose(), "hunter2");
    }
}

#[test]
fn bitwarden_values_from_0_2_2_decrypt() {
    let known: serde_json::Value = serde_json::from_str(include_str!("fixtures/bitwarden.json")).unwrap();
    let text = |name: &str| known[name].as_str().unwrap();
    let key = |kdf| crypto::master_key(b"password", "user@example.com", kdf).unwrap();
    let master = key(Kdf::Pbkdf2 { iterations: 5_000 });
    assert_eq!(STANDARD.encode(*master), text("master"));
    let argon = key(Kdf::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 });
    assert_eq!(STANDARD.encode(*argon), text("argon"));
    assert_eq!(crypto::master_password_hash(&master, b"password"), text("hash"));
    let user = SymmetricKey::stretch(&master).decrypt_key(text("userWrapped")).unwrap();
    assert_eq!(user.decrypt_text(text("text")).unwrap(), "hunter2");
    let private = PrivateKey::from_encrypted(&user, text("privateKey")).unwrap();
    for wrapped in ["orgSha1", "orgSha256"] {
        assert_eq!(private.decrypt_key(text(wrapped)).unwrap().decrypt_text(text("orgText")).unwrap(), "org secret");
    }
    assert_eq!(STANDARD.encode(SymmetricKey::send_key(&[1; 16]).to_bytes().as_slice()), text("sendKey"));
    assert_eq!(crypto::send_password_hash("pw", &[1; 16]), text("sendHash"));
}
