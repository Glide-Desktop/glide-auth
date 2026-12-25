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

## Limits worth knowing

- `org.glide.Keychain` answers only the Glide client, which it recognises by its
  executable path. That keeps other programs out, but it is not a boundary
  against malware running as the same user: such a program can start the real
  client with `LD_PRELOAD`.
- FaceKey answers sudo and polkit only when logind reports an active session at
  the seat and no remote login of that user. While you sit in front of the
  camera, a local program can still ask for sudo and get your face.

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
glide-bus = { path = "../glide-libs/crates/glide-bus" }
glide-config = { path = "../glide-libs/crates/glide-config" }
glide-ipc = { path = "../glide-libs/crates/glide-ipc" }
```

Split from the Glide monorepo with its history in November 2026.
