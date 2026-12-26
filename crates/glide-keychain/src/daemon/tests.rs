use super::*;
use glide_ipc::keychain::{
    AppLink, CardDraft, Draft, FieldDraft, Hidden, ItemKind, ItemRef, LOGIN, Request, Response, SecretKind, Site,
};

const FAST: Params = Params { memory_kib: 64, passes: 1, lanes: 1 };
const NOW: u64 = 2_000_000_000;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glide-keychain-daemon-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("keychain")
}

fn hidden(text: &str) -> Hidden {
    Hidden::new(text.into())
}

fn daemon(name: &str) -> (Daemon, PathBuf) {
    let path = temp(name);
    let mut daemon = Daemon::new(path.clone(), FAST).with_clock(|| NOW);
    assert_eq!(daemon.handle(Request::Create { password: hidden("pw") }), Response::Done);
    (daemon, path)
}

#[test]
fn program_secrets_kept_in_the_local_vault_move_to_the_login_keyring_when_it_opens() {
    let path = temp("migrate");
    let mut local = Local::new(path.clone(), FAST, LOCAL_NAME);
    local.create(&hidden("pw")).unwrap();
    local
        .edit_app_secrets(&mut |items, next| {
            *next += 1;
            let mut item = crate::vault::Item::new(crate::local::SERVICE_COLLECTION, "Chrome Safe Storage", 1);
            item.id = *next;
            item.attributes.insert("application".into(), "chrome".into());
            items.push(item);
        })
        .unwrap();
    drop(local);
    let mut daemon = Daemon::new(path.clone(), FAST);
    assert!(daemon.app_secrets_unlocked(), "program secrets need no password of their own");
    assert!(daemon.app_secrets().unwrap().is_empty());
    assert_eq!(daemon.handle(Request::Unlock { vault: LOCAL.into(), password: hidden("pw") }), Response::Done);
    let moved = daemon.app_secrets().unwrap();
    assert_eq!(moved.iter().map(|item| item.label.as_str()).collect::<Vec<_>>(), ["Chrome Safe Storage"]);
    assert!(daemon.provider(LOCAL).unwrap().app_secrets().unwrap().is_empty(), "the local vault lets them go");
    assert_eq!(daemon.handle(Request::Lock { vault: None }), Response::Done);
    assert!(daemon.app_secrets_unlocked(), "locking every vault leaves program secrets open");
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn without_the_login_module_the_lock_screen_never_turns_the_key_file_into_a_password_prompt() {
    let path = temp("no-module");
    let mut daemon = Daemon::new(path.clone(), FAST);
    daemon
        .edit_app_secrets(&mut |items, next| {
            *next += 1;
            items.push(crate::vault::Item { id: *next, ..crate::vault::Item::new("", "Chrome Safe Storage", 1) });
        })
        .unwrap();
    assert_eq!(daemon.handle(Request::LoginPassword { password: hidden("login") }), Response::Done);
    assert!(Daemon::new(path.clone(), FAST).app_secrets_unlocked(), "the next login opens it without a word");
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn the_key_left_by_the_login_opens_the_app_keys_and_a_password_change_follows() {
    let path = temp("handoff");
    let runtime = path.with_file_name("runtime");
    std::fs::create_dir_all(&runtime).unwrap();
    let (user, uid) = crate::login::current_user().unwrap();
    let key = |password: &str| glide_login_key::wrapping_key(password.as_bytes(), &user, uid).unwrap();
    let store = |daemon: &mut Daemon| {
        daemon
            .edit_app_secrets(&mut |items, next| {
                *next += 1;
                items.push(crate::vault::Item {
                    id: *next,
                    ..crate::vault::Item::new(crate::local::SERVICE_COLLECTION, "Chrome Safe Storage", 1)
                });
            })
            .unwrap();
    };
    std::fs::write(runtime.join(glide_login_key::KEY_FILE), key("first").as_ref()).unwrap();
    let mut daemon = Daemon::new(path.clone(), FAST);
    daemon.watch_login_handoff(runtime.clone());
    store(&mut daemon);
    let mut restarted = Daemon::new(path.clone(), FAST);
    assert!(!restarted.app_secrets_unlocked(), "the keyring was wrapped by the login password");
    restarted.watch_login_handoff(runtime.clone());
    assert!(restarted.app_secrets_unlocked(), "a daemon restarted in the same session still finds the key");

    let mut next_login = Daemon::new(path.clone(), FAST);
    next_login.watch_login_handoff(runtime.clone());
    assert_eq!(next_login.app_secrets().unwrap().len(), 1);

    let rekey = glide_login_key::rekey_bytes(&key("first"), &key("second"));
    std::fs::write(runtime.join(glide_login_key::REKEY_FILE), &*rekey).unwrap();
    next_login.take_login_handoff();
    assert!(!runtime.join(glide_login_key::KEY_FILE).exists(), "the key the login left is stale after a change");
    let mut restarted_again = Daemon::new(path.clone(), FAST);
    restarted_again.watch_login_handoff(runtime);
    assert!(!restarted_again.app_secrets_unlocked(), "a restart in the same session never restores the old wrap");
    let mut after = Daemon::new(path.clone(), FAST);
    let first = Request::Unlock { vault: LOGIN.into(), password: hidden("first") };
    assert_eq!(after.handle(first), Response::WrongPassword);
    assert_eq!(after.handle(Request::Unlock { vault: LOGIN.into(), password: hidden("second") }), Response::Done);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

fn login(name: &str, password: &str, app: &str) -> Draft {
    Draft {
        vault: LOCAL.into(),
        name: name.into(),
        username: "me".into(),
        password: Some(hidden(password)),
        apps: if app.is_empty() {
            Vec::new()
        } else {
            vec![AppLink { name: String::new(), app_id: app.into(), program: String::new() }]
        },
        sites: vec![Site { uri: format!("{}.example", name.to_lowercase()), ..Site::default() }],
        ..Draft::default()
    }
}

fn save(daemon: &mut Daemon, draft: Draft) -> ItemRef {
    match daemon.handle(Request::Save { draft: Box::new(draft) }) {
        Response::Saved { item } => item,
        other => panic!("{other:?}"),
    }
}

fn cleanup(path: &std::path::Path) {
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_vault_is_created_locked_and_unlocked_again() {
    let (mut daemon, path) = daemon("cycle");
    assert_eq!(daemon.handle(Request::Status), Response::Status { exists: true, unlocked: true });
    assert_eq!(daemon.handle(Request::Lock { vault: None }), Response::Done);
    assert_eq!(daemon.handle(Request::Items), Response::Items { list: Vec::new() });
    assert_eq!(
        daemon.handle(Request::Unlock { vault: LOCAL.into(), password: hidden("nope") }),
        Response::WrongPassword
    );
    assert_eq!(daemon.handle(Request::Unlock { vault: LOCAL.into(), password: hidden("pw") }), Response::Done);
    cleanup(&path);
}

#[test]
fn candidates_match_the_app_newest_first_and_skip_the_trash() {
    let (mut daemon, path) = daemon("candidates");
    let old = save(&mut daemon, login("Old", "a", "org.Telegram.desktop"));
    save(&mut daemon, login("Other", "b", "firefox"));
    let Response::Candidates { list } =
        daemon.handle(Request::Candidates { program: None, app_id: Some("org.telegram.desktop".into()) })
    else {
        panic!()
    };
    assert_eq!(list.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(), ["Old"]);
    assert_eq!(list[0].vault_name, LOCAL_NAME);
    daemon.handle(Request::Trash { item: old });
    assert_eq!(
        daemon.handle(Request::Candidates { program: None, app_id: Some("org.telegram.desktop".into()) }),
        Response::Candidates { list: Vec::new() }
    );
    cleanup(&path);
}

#[test]
fn summaries_flag_weak_and_reused_passwords() {
    let (mut daemon, path) = daemon("report");
    save(&mut daemon, login("Router", "admin123", ""));
    let a = save(&mut daemon, login("Hetzner", "Hetzner2024", ""));
    let b = save(&mut daemon, login("GitLab", "Hetzner2024", ""));
    save(&mut daemon, login("GitHub", "c7#Vq2!mWx9tLp4Rz8", ""));
    let Response::Items { list } = daemon.handle(Request::Items) else { panic!() };
    let by_name = |name: &str| list.iter().find(|item| item.name == name).unwrap();
    assert_eq!((by_name("Router").strength, by_name("GitHub").strength), (1, 4));
    assert_eq!(by_name("Hetzner").reused, 1);
    let Response::Report { report } = daemon.handle(Request::Report) else { panic!() };
    assert_eq!(report.weak.len(), 1);
    let mut group = vec![a, b];
    group.sort();
    assert_eq!(report.reused, [group]);
    assert_eq!(report.checked, 4);
    assert!(report.old.is_empty());
    cleanup(&path);
}

#[test]
fn a_totp_code_comes_from_the_stored_key() {
    let (mut daemon, path) = daemon("totp");
    let mut draft = login("GitHub", "x", "");
    draft.totp = Some(hidden("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
    let item = save(&mut daemon, draft);
    let Response::Code { code } = daemon.handle(Request::Totp { item: item.clone() }) else { panic!() };
    assert_eq!(code.code, "279037");
    assert_eq!((code.seconds_left, code.period), (10, 30));
    let Response::Item { detail } = daemon.handle(Request::Item { item }) else { panic!() };
    assert!(detail.summary.has_totp);
    cleanup(&path);
}

#[test]
fn secrets_are_only_given_on_request() {
    let (mut daemon, path) = daemon("secrets");
    let item = save(&mut daemon, login("GitHub", "hunter2", ""));
    let Response::Item { detail } = daemon.handle(Request::Item { item: item.clone() }) else { panic!() };
    assert!(!format!("{detail:?}").contains("hunter2"));
    assert_eq!(detail.password_length, 7);
    assert_eq!(
        daemon.handle(Request::Secret { item, secret: SecretKind::Password }),
        Response::Secret { secret: hidden("hunter2") }
    );
    cleanup(&path);
}

#[test]
fn search_ranks_prefixes_first() {
    let (mut daemon, path) = daemon("search");
    save(&mut daemon, login("GitHub", "a", ""));
    save(&mut daemon, login("MyGit", "b", ""));
    save(&mut daemon, login("Steam", "c", ""));
    let Response::Candidates { list } = daemon.handle(Request::Search { query: "git".into(), limit: 5 }) else {
        panic!()
    };
    assert_eq!(list.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(), ["GitHub", "MyGit"]);
    cleanup(&path);
}

#[test]
fn a_leaked_password_shows_in_the_report_and_is_not_asked_again_for_a_day() {
    let (mut daemon, path) = daemon("leaks");
    let item = save(&mut daemon, login("Router", "password", ""));
    save(&mut daemon, login("GitHub", "c7#Vq2!mWx9tLp4Rz8", ""));
    let hashes = daemon.leak_hashes();
    assert_eq!(hashes.len(), 2);
    let found = crate::leaks::check(&hashes, |_| Ok("1E4C9B93F3F0682250B6CF8331B7EE68FD8:12\n".into())).unwrap();
    daemon.store_leaks(found);
    let Response::Report { report } = daemon.handle(Request::Report) else { panic!() };
    assert_eq!(report.leaked, [item]);
    assert!(daemon.leak_hashes().is_empty(), "checked passwords wait a day");
    cleanup(&path);
}

#[test]
fn a_keepass_database_joins_as_a_vault_and_is_remembered() {
    let (mut daemon, path) = daemon("keepass");
    let file = path.with_file_name("Family.kdbx");
    crate::kdbx::vault_tests_sample(&file, "door");
    let add = |password: &str| Request::AddKeePass {
        path: file.display().to_string(),
        password: hidden(password),
        name: String::new(),
    };
    assert_eq!(daemon.handle(add("window")), Response::WrongPassword);
    assert_eq!(daemon.handle(add("door")), Response::VaultAdded { vault: "keepass-1".into() });
    assert_eq!(daemon.handle(add("door")), Response::VaultAdded { vault: "keepass-1".into() }, "added once");
    let Response::Items { list } = daemon.handle(Request::Items) else { panic!() };
    assert!(list.iter().any(|item| item.item.vault == "keepass-1" && item.name == "Jira"));

    let mut again = Daemon::new(path.clone(), FAST).with_clock(|| NOW);
    let Response::Vaults { list, .. } = again.handle(Request::Vaults) else { panic!() };
    let keepass = list.iter().find(|vault| vault.id == "keepass-1").expect("remembered");
    assert_eq!((keepass.name.as_str(), keepass.unlocked), ("Family", false));
    assert_eq!(again.handle(Request::RemoveVault { vault: "keepass-1".into() }), Response::Done);
    assert!(file.exists(), "removing the vault leaves the file alone");
    let again = Daemon::new(path.clone(), FAST).with_clock(|| NOW);
    assert!(again.provider("keepass-1").is_err());
    cleanup(&path);
}

#[test]
fn a_keepass_file_changed_by_another_program_is_read_when_the_vaults_are_listed() {
    let (mut daemon, path) = daemon("follow");
    let file = path.with_file_name("Family.kdbx");
    crate::kdbx::vault_tests_sample(&file, "door");
    let add = Request::AddKeePass { path: file.display().to_string(), password: hidden("door"), name: String::new() };
    assert_eq!(daemon.handle(add), Response::VaultAdded { vault: "keepass-1".into() });
    let names = |daemon: &mut Daemon| {
        assert!(matches!(daemon.handle(Request::Vaults), Response::Vaults { .. }));
        let Response::Items { list } = daemon.handle(Request::Items) else { panic!() };
        list.into_iter().map(|item| item.name).collect::<Vec<_>>()
    };

    let mut elsewhere = Daemon::new(temp("follow-elsewhere"), FAST);
    let add = Request::AddKeePass { path: file.display().to_string(), password: hidden("door"), name: String::new() };
    assert_eq!(elsewhere.handle(add), Response::VaultAdded { vault: "keepass-1".into() });
    save(&mut elsewhere, Draft { vault: "keepass-1".into(), ..login("Steam", "new", "") });
    assert_eq!(names(&mut daemon), ["Jira", "Steam"]);

    std::fs::write(&file, b"half a file").unwrap();
    assert_eq!(names(&mut daemon), ["Jira", "Steam"], "an unreadable file does not take the items away");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(names(&mut daemon), ["Jira", "Steam"]);
    cleanup(&path);
}

fn card_with_a_hidden_field() -> Draft {
    Draft {
        vault: LOCAL.into(),
        kind: ItemKind::Card,
        name: "Visa".into(),
        fields: vec![FieldDraft { name: "PIN".into(), value: hidden("4321"), hidden: true }],
        card: Some(CardDraft {
            holder: "Artem".into(),
            number: hidden("4111111111111111"),
            code: hidden("123"),
            ..CardDraft::default()
        }),
        ..Draft::default()
    }
}

fn as_the_editor_sends_it(daemon: &mut Daemon, item: &ItemRef) -> Draft {
    let Response::Item { detail } = daemon.handle(Request::Item { item: item.clone() }) else { panic!() };
    Draft {
        item: Some(item.clone()),
        vault: item.vault.clone(),
        kind: detail.summary.kind,
        name: detail.summary.name.clone(),
        fields: detail
            .fields
            .iter()
            .map(|field| FieldDraft { name: field.name.clone(), value: hidden(&field.value), hidden: field.hidden })
            .collect(),
        notes: "edited".into(),
        card: detail.card.as_ref().map(|card| CardDraft { holder: card.holder.clone(), ..CardDraft::default() }),
        ..Draft::default()
    }
}

fn secret_of(daemon: &mut Daemon, item: &ItemRef, secret: SecretKind) -> String {
    let Response::Secret { secret } = daemon.handle(Request::Secret { item: item.clone(), secret }) else { panic!() };
    secret.expose().to_string()
}

#[test]
fn an_edit_that_never_saw_the_hidden_values_keeps_them() {
    let (mut daemon, path) = daemon("hidden-edit");
    let Response::Saved { item } = daemon.handle(Request::Save { draft: Box::new(card_with_a_hidden_field()) }) else {
        panic!()
    };
    let edit = as_the_editor_sends_it(&mut daemon, &item);
    assert!(edit.fields[0].value.is_empty(), "the detail never carries a hidden value");
    assert!(matches!(daemon.handle(Request::Save { draft: Box::new(edit) }), Response::Saved { .. }));
    assert_eq!(secret_of(&mut daemon, &item, SecretKind::Field("PIN".into())), "4321");
    assert_eq!(secret_of(&mut daemon, &item, SecretKind::CardNumber), "4111111111111111");
    cleanup(&path);
}

#[test]
fn hidden_fields_with_the_same_name_are_read_by_position() {
    let (mut daemon, path) = daemon("same-name-fields");
    let draft = Draft {
        vault: LOCAL.into(),
        kind: ItemKind::Login,
        name: "Bank".into(),
        fields: vec![
            FieldDraft { name: "Security answer".into(), value: hidden("Kyiv"), hidden: true },
            FieldDraft { name: "Security answer".into(), value: hidden("Rex"), hidden: true },
        ],
        ..Draft::default()
    };
    let Response::Saved { item } = daemon.handle(Request::Save { draft: Box::new(draft) }) else { panic!() };
    assert_eq!(secret_of(&mut daemon, &item, SecretKind::FieldAt(0)), "Kyiv");
    assert_eq!(secret_of(&mut daemon, &item, SecretKind::FieldAt(1)), "Rex");
    assert_eq!(secret_of(&mut daemon, &item, SecretKind::Field("Security answer".into())), "Kyiv");
    assert!(matches!(
        daemon.handle(Request::Secret { item: item.clone(), secret: SecretKind::FieldAt(2) }),
        Response::Error { .. }
    ));
    cleanup(&path);
}

#[test]
fn moving_to_another_vault_carries_every_secret_and_keeps_the_original_in_the_trash() {
    let (mut daemon, path) = daemon("move");
    let file = path.with_file_name("Family.kdbx");
    crate::kdbx::vault_tests_sample(&file, "door");
    let add = Request::AddKeePass { path: file.display().to_string(), password: hidden("door"), name: String::new() };
    assert_eq!(daemon.handle(add), Response::VaultAdded { vault: "keepass-1".into() });
    let Response::Saved { item } = daemon.handle(Request::Save { draft: Box::new(card_with_a_hidden_field()) }) else {
        panic!()
    };
    let mut edit = as_the_editor_sends_it(&mut daemon, &item);
    edit.vault = "keepass-1".into();
    let Response::Saved { item: moved } = daemon.handle(Request::Save { draft: Box::new(edit) }) else { panic!() };
    assert_eq!(moved.vault, "keepass-1");
    assert_eq!(secret_of(&mut daemon, &moved, SecretKind::Field("PIN".into())), "4321");
    assert_eq!(secret_of(&mut daemon, &moved, SecretKind::CardNumber), "4111111111111111");
    assert_eq!(secret_of(&mut daemon, &moved, SecretKind::CardCode), "123");
    assert!(daemon.record(&item).is_ok_and(|record| record.deleted.is_some()), "the original waits in the Trash");
    cleanup(&path);
}

#[test]
fn an_import_fills_the_chosen_vault_and_an_export_carries_it_back() {
    let (mut daemon, path) = daemon("transfer");
    let csv = "name,url,username,password\nGitHub,https://github.com,artem,hunter2\n,,,\nRouter,,admin,admin123\n";
    let contents = hidden(csv);
    assert_eq!(
        daemon.handle(Request::Import { vault: LOCAL.into(), contents, password: None, binary: false }),
        Response::Imported { count: 2, skipped: 0 }
    );
    let Response::Exported { data, count } =
        daemon.handle(Request::Export { vault: None, password: hidden("file pw") })
    else {
        panic!()
    };
    assert_eq!(count, 2);
    assert!(!data.contains("hunter2"));
    assert_eq!(
        daemon.handle(Request::Import { vault: LOCAL.into(), contents: hidden(&data), password: None, binary: false }),
        Response::NeedsFilePassword
    );
    assert_eq!(
        daemon.handle(Request::Import {
            vault: LOCAL.into(),
            contents: hidden(&data),
            password: Some(hidden("file pw")),
            binary: false
        }),
        Response::Imported { count: 2, skipped: 0 }
    );
    let Response::Items { list } = daemon.handle(Request::Items) else { panic!() };
    assert_eq!(list.len(), 4);
    cleanup(&path);
}

#[test]
fn mutating_requests_are_known() {
    assert!(mutates(&Request::Lock { vault: None }));
    assert!(!mutates(&Request::Items));
}
