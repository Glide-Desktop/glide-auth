# Glide authentication

The authentication parts of the [Glide desktop](https://github.com/Glide-Desktop):

| Crate | What it is |
|---|---|
| `glide-keychain` | the keychain daemon: local, Bitwarden / Vaultwarden and KeePass vaults, the app-keys keyring and the `org.freedesktop.secrets` service |
| `glide-pam` | `pam_glide_keychain.so`, which opens the app-keys keyring with the login password |
| `glide-login-key` | the key derivation shared by the PAM module and the daemon |
| `glide-face` | FaceKey (`facekey`), face unlock for the lock screen, polkit and sudo |

The FaceKey models and ONNX Runtime are not in this repository; see
`crates/glide-face`.

## Build

```sh
cargo build --release
```

The shared crates come from a tag of
[glide-libs](https://github.com/Glide-Desktop/glide-libs). To build against a
checkout of glide-libs next to this one, create `.cargo/config.toml` (ignored
by git):

```toml
[patch."https://github.com/Glide-Desktop/glide-libs"]
glide-config = { path = "../glide-libs/crates/glide-config" }
glide-ipc = { path = "../glide-libs/crates/glide-ipc" }
```

Split from the Glide monorepo with its history in November 2026.
