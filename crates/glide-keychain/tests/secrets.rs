use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use glide_ipc::keychain::{Hidden, LOGIN, Request, Response};
use glide_keychain::daemon::Daemon;
use glide_keychain::secrets::{self, BUS_NAME, ROOT, Secrets};
use glide_keychain::service::Service;
use glide_keychain::vault::Params;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

const FAST: Params = Params { memory_kib: 64, passes: 1, lanes: 1 };
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

struct Bus {
    child: Child,
    address: String,
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn private_bus() -> Option<Bus> {
    let mut child = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address=1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .inspect_err(|err| eprintln!("no dbus-daemon ({err}); skipping"))
        .ok()?;
    let mut address = String::new();
    BufReader::new(child.stdout.take()?).read_line(&mut address).ok()?;
    Some(Bus { child, address: address.trim().to_string() })
}

fn connect(bus: &Bus) -> glide_bus::Connection {
    glide_bus::connection::Builder::address(bus.address.as_str()).unwrap().build().unwrap()
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glide-keychain-secrets-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("keychain")
}

type Found = (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>);
type SecretValue = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

fn proxy<'a>(client: &'a glide_bus::Connection, at: &'a str, interface: &'a str) -> glide_bus::Proxy<'a> {
    glide_bus::Proxy::new(client, BUS_NAME, at, interface).unwrap()
}

fn chrome() -> HashMap<&'static str, &'static str> {
    HashMap::from([("application", "chrome"), ("xdg:schema", "chrome_libsecret_os_crypt_password_v2")])
}

fn create(
    collection: &glide_bus::Proxy<'_>, session: &OwnedObjectPath, value: &[u8],
) -> (OwnedObjectPath, OwnedObjectPath) {
    let mut properties: HashMap<&str, Variant<'_>> = HashMap::new();
    properties.insert("org.freedesktop.Secret.Item.Label", Variant::from("Chrome Safe Storage"));
    properties.insert("org.freedesktop.Secret.Item.Attributes", Variant::from(chrome()));
    let secret = (session.clone(), Vec::<u8>::new(), value.to_vec(), "text/plain");
    collection.call("CreateItem", &(properties, secret, true)).unwrap()
}

fn secret_tool(bus: &Bus, args: &[&str], input: Option<&str>) -> Option<(bool, String)> {
    use std::io::Write;
    let mut child = Command::new("secret-tool")
        .args(args)
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .inspect_err(|err| eprintln!("no secret-tool ({err}); skipping"))
        .ok()?;
    let mut stdin = child.stdin.take()?;
    if let Some(input) = input {
        stdin.write_all(input.as_bytes()).ok()?;
    }
    drop(stdin);
    let output = child.wait_with_output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
    Some((output.status.success(), text))
}

#[test]
fn libsecret_stores_and_finds_a_secret_without_any_vault_or_password() {
    let Some(bus) = private_bus() else {
        return;
    };
    let path = temp("libsecret");
    let service = Service::start(Daemon::new(path.clone(), FAST), Arc::new(|_| {}));
    let server = connect(&bus);
    let store = Secrets::new(Arc::clone(&service), Arc::new(|_| {}), secrets::index::path_beside(&path));
    secrets::serve(&server, &store).unwrap();
    secrets::claim(&server, true);
    let Some((stored, log)) =
        secret_tool(&bus, &["store", "--label=git: example.org", "service", "git", "user", "artem"], Some("tok-9f2"))
    else {
        return;
    };
    assert!(stored, "secret-tool store failed: {log}");
    let (found, value) = secret_tool(&bus, &["lookup", "service", "git", "user", "artem"], None).unwrap();
    assert!(found, "secret-tool lookup failed: {value}");
    assert_eq!(value.trim(), "tok-9f2");
    let (_, missing) = secret_tool(&bus, &["lookup", "service", "git", "user", "someone"], None).unwrap();
    assert!(missing.trim().is_empty());
    let (cleared, log) = secret_tool(&bus, &["clear", "service", "git"], None).unwrap();
    assert!(cleared, "secret-tool clear failed: {log}");
    let (_, gone) = secret_tool(&bus, &["lookup", "service", "git", "user", "artem"], None).unwrap();
    assert!(gone.trim().is_empty(), "the cleared secret is gone");
    assert!(!path.exists(), "program secrets never create the password vault");
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

fn serve(
    bus: &Bus, service: &Arc<Service>, path: &std::path::Path, events: glide_keychain::service::Events,
) -> glide_bus::Connection {
    let server = connect(bus);
    let store = Secrets::new(Arc::clone(service), events, secrets::index::path_beside(path));
    secrets::serve(&server, &store).unwrap();
    secrets::claim(&server, true);
    server
}

#[test]
fn a_keyring_wrapped_by_the_login_password_waits_for_it_and_a_closed_island_answers_at_once() {
    let (Some(first), Some(second)) = (private_bus(), private_bus()) else {
        return;
    };
    let path = temp("wrapped");
    let runtime = path.with_file_name("runtime");
    std::fs::create_dir_all(&runtime).unwrap();
    let (user, uid) = glide_keychain::login::current_user().unwrap();
    let key = glide_login_key::wrapping_key(b"login-pw", &user, uid).unwrap();
    std::fs::write(runtime.join(glide_login_key::KEY_FILE), key.as_ref()).unwrap();
    let mut daemon = Daemon::new(path.clone(), FAST);
    daemon.watch_login_handoff(runtime);
    let service = Service::start(daemon, Arc::new(|_| {}));
    let _first_server = serve(&first, &service, &path, Arc::new(|_| {}));
    let client = connect(&first);
    let root = proxy(&client, ROOT, SERVICE);
    let (_, session): (OwnedVariant, OwnedObjectPath) =
        root.call("OpenSession", &("plain", Variant::from(""))).unwrap();
    let collection = proxy(&client, "/org/freedesktop/secrets/collection/login", COLLECTION);
    let (item, _) = create(&collection, &session, b"chrome-key-0451");
    assert_eq!(service.handle(Request::LoginPassword { password: Hidden::new("login-pw".into()) }), Response::Done);
    assert_eq!(service.handle(Request::Lock { vault: None }), Response::Done);
    let still: HashMap<OwnedObjectPath, SecretValue> = root.call("GetSecrets", &(vec![item.clone()], session)).unwrap();
    assert_eq!(still[&item].2, b"chrome-key-0451", "locking the vaults leaves program secrets open");

    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    let restarted = Service::start(Daemon::new(path.clone(), FAST), Arc::new(|_| {}));
    let _second_server = serve(&second, &restarted, &path, Arc::new(move |event| seen.lock().unwrap().push(event)));
    let client = connect(&second);
    let root = proxy(&client, ROOT, SERVICE);
    let (_, session): (OwnedVariant, OwnedObjectPath) =
        root.call("OpenSession", &("plain", Variant::from(""))).unwrap();
    let found: Found = root.call("SearchItems", &(chrome(),)).unwrap();
    assert_eq!(found, (Vec::new(), vec![item.clone()]), "after a restart the wrapped keyring waits for the login");

    let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = root.call("Unlock", &(vec![item.clone()],)).unwrap();
    let prompt_proxy = proxy(&client, prompt.as_str(), "org.freedesktop.Secret.Prompt");
    let mut completed = prompt_proxy.receive_signal("Completed").unwrap();
    let () = prompt_proxy.call("Prompt", &("",)).unwrap();
    assert!(events.lock().unwrap().iter().any(|event| matches!(
        event,
        Response::UnlockRequested { vault: Some(vault), .. } if vault == LOGIN
    )));
    let asked = std::time::Instant::now();
    assert_eq!(restarted.handle(Request::PromptClosed), Response::Done);
    let (dismissed, _): (bool, OwnedVariant) = completed.next().unwrap().body().deserialize().unwrap();
    assert!(
        dismissed && asked.elapsed() < std::time::Duration::from_secs(5),
        "a closed island never keeps a program waiting"
    );

    let wrong = Request::Unlock { vault: LOGIN.into(), password: Hidden::new("nope".into()) };
    assert_eq!(restarted.handle(wrong), Response::WrongPassword);
    let right = Request::Unlock { vault: LOGIN.into(), password: Hidden::new("login-pw".into()) };
    assert_eq!(restarted.handle(right), Response::Done);
    let open: HashMap<OwnedObjectPath, SecretValue> = root.call("GetSecrets", &(vec![item.clone()], session)).unwrap();
    assert_eq!(open[&item].2, b"chrome-key-0451");
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_clients_sessions_go_away_with_the_client() {
    let Some(bus) = private_bus() else {
        return;
    };
    let path = temp("departed");
    let service = Service::start(Daemon::new(path.clone(), FAST), Arc::new(|_| {}));
    let _server = serve(&bus, &service, &path, Arc::new(|_| {}));
    let stays = connect(&bus);
    let stays_root = proxy(&stays, ROOT, SERVICE);
    let (_, kept): (OwnedVariant, OwnedObjectPath) =
        stays_root.call("OpenSession", &("plain", Variant::from(""))).unwrap();

    let leaver = connect(&bus);
    let leaving: OwnedObjectPath = {
        let root = proxy(&leaver, ROOT, SERVICE);
        let (_, session): (OwnedVariant, OwnedObjectPath) =
            root.call("OpenSession", &("plain", Variant::from(""))).unwrap();
        let known = stays_root.call::<_, _, HashMap<OwnedObjectPath, SecretValue>>(
            "GetSecrets",
            &(Vec::<OwnedObjectPath>::new(), session.clone()),
        );
        assert!(known.is_ok(), "the session works while its client is connected");
        session
    };
    drop(leaver);

    let started = std::time::Instant::now();
    loop {
        let gone = stays_root
            .call::<_, _, HashMap<OwnedObjectPath, SecretValue>>(
                "GetSecrets",
                &(Vec::<OwnedObjectPath>::new(), leaving.clone()),
            )
            .map_err(|err| err.to_string());
        if gone.as_ref().is_err_and(|err| err.contains("NoSession")) {
            break;
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "the session outlived its client: {gone:?}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let still: HashMap<OwnedObjectPath, SecretValue> =
        stays_root.call("GetSecrets", &(Vec::<OwnedObjectPath>::new(), kept)).unwrap();
    assert!(still.is_empty(), "a client that stays keeps its session");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn programs_store_and_read_secrets_that_stay_encrypted() {
    let Some(bus) = private_bus() else {
        return;
    };
    let path = temp("flow");
    let service = Service::start(Daemon::new(path.clone(), FAST), Arc::new(|_| {}));
    let _server = serve(&bus, &service, &path, Arc::new(|_| {}));
    let client = connect(&bus);
    let root = proxy(&client, ROOT, SERVICE);

    let refused = root.call::<_, _, (OwnedVariant, OwnedObjectPath)>("OpenSession", &(DH, Variant::from(vec![1u8])));
    assert!(refused.unwrap_err().to_string().contains("InvalidArgs"), "a public key outside the group is refused");
    let unknown = root.call::<_, _, (OwnedVariant, OwnedObjectPath)>("OpenSession", &("rot13", Variant::from("")));
    assert!(unknown.unwrap_err().to_string().contains("NotSupported"));
    let (_, session): (OwnedVariant, OwnedObjectPath) =
        root.call("OpenSession", &("plain", Variant::from(""))).unwrap();
    let alias: OwnedObjectPath = root.call("ReadAlias", &("default",)).unwrap();
    let collection = proxy(&client, alias.as_str(), COLLECTION);

    let (item, prompt) = create(&collection, &session, b"first-key");
    assert_eq!(prompt.as_str(), "/");
    let (again, _) = create(&collection, &session, b"chrome-key-0451");
    assert_eq!(again, item, "replace=true overwrites the item with the same attributes");
    let found: Found = root.call("SearchItems", &(chrome(),)).unwrap();
    assert_eq!(found, (vec![item.clone()], Vec::new()));
    let secrets: HashMap<OwnedObjectPath, SecretValue> =
        root.call("GetSecrets", &(vec![item.clone()], session.clone())).unwrap();
    assert_eq!(secrets[&item].2, b"chrome-key-0451");

    let (dh, public) = secrets::session::Client::start().unwrap();
    let (reply, sealed_session): (OwnedVariant, OwnedObjectPath) =
        root.call("OpenSession", &(DH, Variant::from(public))).unwrap();
    let key = dh.finish(&Vec::<u8>::try_from(reply).unwrap()).unwrap();
    let (iv, value): (Vec<u8>, Vec<u8>) = {
        let secrets: HashMap<OwnedObjectPath, SecretValue> =
            root.call("GetSecrets", &(vec![item.clone()], sealed_session.clone())).unwrap();
        (secrets[&item].1.clone(), secrets[&item].2.clone())
    };
    assert_ne!(value, b"chrome-key-0451", "a DH session carries ciphertext over the bus");
    assert_eq!(key.open(&iv, &value).unwrap().as_slice(), b"chrome-key-0451");
    let (iv, value) = key.seal(b"sealed-write").unwrap();
    let item_proxy = proxy(&client, item.as_str(), ITEM);
    let () = item_proxy.call("SetSecret", &((sealed_session, iv, value, "text/plain"),)).unwrap();
    let (plain,): (SecretValue,) = item_proxy.call("GetSecret", &(session.clone(),)).unwrap();
    assert_eq!(plain.2, b"sealed-write", "a sealed write is stored as its plain text");

    let keyring = std::fs::read(path.with_file_name("login-keyring")).unwrap();
    assert!(!keyring.windows(12).any(|window| window == b"sealed-write"), "the keyring file holds ciphertext only");
    let index = std::fs::read_to_string(secrets::index::path_beside(&path)).unwrap();
    assert!(!index.contains("chrome"), "the lookup index holds salted hashes only");

    let item_proxy = proxy(&client, item.as_str(), ITEM);
    let secret = (session.clone(), Vec::<u8>::new(), b"rotated".to_vec(), "text/plain");
    let () = item_proxy.call("SetSecret", &(secret,)).unwrap();
    let reply = item_proxy.call_method("GetSecret", &(session,)).unwrap();
    assert!(
        reply.data().windows(10).any(|field| field == b"\x08(oayays)\0"),
        "GetSecret answers one Secret struct, as go-keyring (gh) and the spec expect, not four loose arguments"
    );
    let (value,): (SecretValue,) = reply.body().deserialize().unwrap();
    assert_eq!(value.2, b"rotated");
    let deleted: OwnedObjectPath = item_proxy.call("Delete", &()).unwrap();
    assert_eq!(deleted.as_str(), "/");
    let found: Found = root.call("SearchItems", &(chrome(),)).unwrap();
    assert_eq!(found, (Vec::new(), Vec::new()));
    let Response::Items { list } = service.handle(Request::Items) else { panic!() };
    assert!(list.is_empty(), "program secrets never show up as logins");
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
