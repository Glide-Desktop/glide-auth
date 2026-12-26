use std::path::PathBuf;

use glide_ipc::keychain::{Draft, Hidden, ItemKind, ItemRef, Keep, Login, Request, SyncState};

use super::Bitwarden;
use super::api::text;
use super::fake::{EMAIL, PASSWORD, Server};
use crate::provider::{Fault, Provider};

const NOW: u64 = 1_800_000_000;

/// Changes made the way `Service` makes them: at once when the server can be asked, queued otherwise.
impl Bitwarden {
    fn send(&mut self, request: &Request) -> Option<Result<String, Fault>> {
        let job = self.start_change(request, NOW)?;
        Some(self.end_change(job.run(), NOW))
    }

    fn item(&self, id: &str) -> ItemRef {
        ItemRef::new(self.vault().id, id)
    }

    pub(super) fn save_now(&mut self, draft: &Draft, now: u64) -> Result<String, Fault> {
        self.send(&Request::Save { draft: Box::new(draft.clone()) }).unwrap_or_else(|| self.save(draft, now))
    }

    pub(super) fn trash_now(&mut self, id: &str, now: u64) -> Result<(), Fault> {
        self.send(&Request::Trash { item: self.item(id) }).map_or_else(|| self.trash(id, now), |done| done.map(drop))
    }

    pub(super) fn restore_now(&mut self, id: &str) -> Result<(), Fault> {
        self.send(&Request::Restore { item: self.item(id) }).map_or_else(|| self.restore(id), |done| done.map(drop))
    }

    pub(super) fn purge_now(&mut self, id: &str) -> Result<(), Fault> {
        self.send(&Request::Purge { item: self.item(id) }).map_or_else(|| self.purge(id), |done| done.map(drop))
    }
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glide-bitwarden-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn login(server: &Server) -> Login {
    Login {
        server: server.url.clone(),
        email: EMAIL.into(),
        password: Hidden::new(PASSWORD.into()),
        name: "Робота".into(),
        two_factor: None,
        device_code: None,
        api_key: None,
    }
}

fn draft(name: &str, password: &str) -> Draft {
    Draft {
        kind: ItemKind::Login,
        name: name.into(),
        username: "artem".into(),
        password: Some(Hidden::new(password.into())),
        ..Draft::default()
    }
}

fn edit(vault: &Bitwarden, id: &str, name: &str, password: &str) -> Draft {
    Draft { item: Some(ItemRef::new(vault.vault().id, id)), ..draft(name, password) }
}

fn names(vault: &Bitwarden) -> Vec<String> {
    let mut names: Vec<String> = vault
        .records()
        .expect("records")
        .iter()
        .filter(|record| record.deleted.is_none())
        .map(|record| record.name.clone())
        .collect();
    names.sort();
    names
}

fn sync(vault: &mut Bitwarden) {
    let job = vault.prepare_sync(true, NOW).expect("an open vault syncs");
    vault.apply_sync(job.run(NOW), NOW);
}

#[test]
fn a_login_keeps_only_ciphertext_on_the_server_and_on_disk() {
    let server = Server::start();
    let home = dir("login");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    assert_eq!(vault.vault().name, "Робота");
    let id = vault.save_now(&draft("GitHub", "c7#Vq2!mWx9tLp4Rz8"), NOW).expect("save");
    assert!(!id.starts_with("new:"), "an online save gets the server's id");
    let stored = serde_json::to_string(&server.state.lock().expect("state").ciphers).expect("json");
    assert!(!stored.contains("GitHub") && !stored.contains("c7#Vq2"), "the server sees only ciphertext");
    let on_disk = std::fs::read_to_string(home.join(format!("{}.json", vault.vault().id))).expect("account file");
    assert!(!on_disk.contains("GitHub") && !on_disk.contains("c7#Vq2") && !on_disk.contains(PASSWORD));
    vault.lock();
    assert_eq!(vault.unlock(&Hidden::new("wrong".into())), Err(Fault::WrongPassword));
    vault.unlock(&Hidden::new(PASSWORD.into())).expect("unlock");
    assert_eq!(names(&vault), ["GitHub"], "unlocking reads the cached copy without the network");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_wrong_master_password_is_told_apart() {
    let server = Server::start();
    let home = dir("wrong");
    let mut bad = login(&server);
    bad.password = Hidden::new("nope".into());
    assert_eq!(Bitwarden::login(&home, &bad, NOW).map(|_| ()), Err(super::LoginError::WrongPassword));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_new_device_is_confirmed_once_and_keeps_its_id() {
    let server = Server::start();
    server.state.lock().expect("state").verify_devices = true;
    let home = dir("device");
    assert_eq!(Bitwarden::login(&home, &login(&server), NOW).map(|_| ()), Err(super::LoginError::DeviceCode));
    let mut confirmed = login(&server);
    confirmed.device_code = Some(super::fake::DEVICE_OTP.into());
    let first = Bitwarden::login(&home, &confirmed, NOW).expect("a confirmed device signs in");
    let second = Bitwarden::login(&home, &login(&server), NOW).expect("the same device needs no code again");
    assert_eq!(first.account().device, second.account().device);
    Bitwarden::send_login_email(&home, &login(&server)).expect("email");
    assert_eq!(server.state.lock().expect("state").emails, [first.account().device.clone()]);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn offline_changes_queue_and_reach_the_server_with_its_ids() {
    let server = Server::start();
    let home = dir("offline");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let kept = vault.save_now(&draft("Router", "admin123"), NOW).expect("save");
    server.go_offline(true);
    let fresh = vault.save_now(&draft("Hetzner", "Hetzner2024"), NOW).expect("an offline save is queued");
    assert!(fresh.starts_with("new:"));
    vault.save_now(&edit(&vault, &fresh, "Hetzner Cloud", "Hetzner2025"), NOW).expect("a second edit is queued");
    vault.trash_now(&kept, NOW).expect("an offline trash is queued");
    assert_eq!(names(&vault), ["Hetzner Cloud"], "queued changes show at once");
    assert!(matches!(vault.vault().sync, SyncState::Offline { pending: 2 }), "{:?}", vault.vault().sync);
    sync(&mut vault);
    assert!(matches!(vault.vault().sync, SyncState::Offline { .. }), "an offline sync keeps the queue");
    server.go_offline(false);
    sync(&mut vault);
    assert_eq!(vault.vault().sync, SyncState::Synced { at: NOW });
    assert_eq!(names(&vault), ["Hetzner Cloud"]);
    assert!(vault.records().expect("records").iter().all(|record| !record.id.starts_with("new:")));
    let state = server.state.lock().expect("state");
    assert_eq!(state.ciphers.len(), 2, "the two saves of one new item make one item");
    let trashed = state.ciphers.iter().find(|cipher| text(cipher, "id") == Some(kept.as_str())).expect("kept");
    assert!(text(trashed, "deletedDate").is_some());
    drop(state);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_new_item_trashed_and_purged_offline_never_reaches_the_server() {
    let server = Server::start();
    let home = dir("purged");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    server.go_offline(true);
    let fresh = vault.save_now(&draft("Draft", "x"), NOW).expect("queued");
    vault.trash_now(&fresh, NOW).expect("trash");
    vault.purge_now(&fresh).expect("purge");
    assert!(vault.account().queue.is_empty(), "{:?}", vault.account().queue);
    server.go_offline(false);
    sync(&mut vault);
    assert!(server.state.lock().expect("state").ciphers.is_empty());
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_clash_survives_locking_and_resolves_either_way() {
    let server = Server::start();
    let home = dir("clash");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    server.go_offline(true);
    vault.save_now(&edit(&vault, &id, "GitLab", "mine"), NOW).expect("queued edit");
    server.state.lock().expect("state").touch(&id);
    server.go_offline(false);
    sync(&mut vault);
    assert!(vault.account().queue.is_empty());
    vault.lock();
    vault.unlock(&Hidden::new(PASSWORD.into())).expect("unlock");
    let conflicts = vault.conflicts();
    assert_eq!(conflicts.len(), 1, "a clash is kept on disk, not only in memory");
    assert_eq!(conflicts[0].local_password.expose(), "mine");
    assert_eq!(conflicts[0].remote_password.expose(), "first");
    vault.resolve(&id, Keep::Local).expect("resolve");
    assert!(vault.conflicts().is_empty());
    sync(&mut vault);
    let record = vault.records().expect("records").iter().find(|record| record.id == id).cloned().expect("item");
    assert_eq!(record.password_text(), "mine");
    let _ = std::fs::remove_dir_all(home);
}

fn server_password(vault: &Bitwarden, id: &str) -> String {
    vault.records().expect("records").iter().find(|record| record.id == id).expect("item").password_text()
}

#[test]
fn an_item_edited_again_while_its_offline_edit_waits_in_the_queue_lands_the_newest_edit_without_a_clash() {
    let server = Server::start();
    let home = dir("requeue");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    server.go_offline(true);
    vault.save_now(&edit(&vault, &id, "GitLab", "offline"), NOW).expect("queued edit");
    server.go_offline(false);
    vault.save_now(&edit(&vault, &id, "GitLab", "newest"), NOW).expect("second edit");
    vault.trash_now(&id, NOW).expect("trash");
    sync(&mut vault);
    assert!(vault.conflicts().is_empty(), "{:?}", vault.account().clashes);
    assert!(vault.account().queue.is_empty(), "{:?}", vault.account().queue);
    assert_eq!(server_password(&vault, &id), "newest");
    let state = server.state.lock().expect("state");
    let stored = state.ciphers.iter().find(|cipher| text(cipher, "id") == Some(id.as_str())).expect("item");
    assert!(text(stored, "deletedDate").is_some(), "the trash follows the queued edit");
    drop(state);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn an_online_edit_of_an_item_still_in_the_queue_joins_the_queue_instead_of_overtaking_it() {
    let server = Server::start();
    let home = dir("overtake");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    let job = vault.prepare_sync(true, NOW).expect("job");
    vault.save_now(&edit(&vault, &id, "GitLab", "during"), NOW).expect("queued while syncing");
    vault.apply_sync(job.run(NOW), NOW);
    assert_eq!(vault.account().queue.len(), 1);
    let requests = server.state.lock().expect("state").requests.len();
    vault.save_now(&edit(&vault, &id, "GitLab", "newest"), NOW).expect("edit");
    assert_eq!(server.state.lock().expect("state").requests.len(), requests, "nothing was pushed past the queue");
    sync(&mut vault);
    assert!(vault.conflicts().is_empty(), "{:?}", vault.account().clashes);
    assert_eq!(server_password(&vault, &id), "newest");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn an_edit_made_while_a_sync_pushes_an_earlier_edit_of_the_same_item_is_not_a_clash() {
    let server = Server::start();
    let home = dir("rebase");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    server.go_offline(true);
    vault.save_now(&edit(&vault, &id, "GitLab", "offline"), NOW).expect("queued edit");
    server.go_offline(false);
    let job = vault.prepare_sync(true, NOW).expect("job");
    vault.save_now(&edit(&vault, &id, "GitLab", "during"), NOW).expect("queued while syncing");
    vault.apply_sync(job.run(NOW), NOW);
    sync(&mut vault);
    assert!(vault.conflicts().is_empty(), "{:?}", vault.account().clashes);
    assert!(vault.account().queue.is_empty());
    assert_eq!(server_password(&vault, &id), "during");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_queued_edit_the_server_refuses_becomes_a_conflict_instead_of_vanishing() {
    let server = Server::start();
    let home = dir("refused-edit");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    server.go_offline(true);
    vault.save_now(&edit(&vault, &id, "GitLab", "mine"), NOW).expect("queued edit");
    server.state.lock().expect("state").refuse_writes = true;
    server.go_offline(false);
    sync(&mut vault);
    assert!(vault.account().queue.is_empty());
    assert!(matches!(vault.vault().sync, SyncState::Failed { .. }), "{:?}", vault.vault().sync);
    let conflicts = vault.conflicts();
    assert_eq!(conflicts.len(), 1, "the refused edit is kept for the user to decide");
    assert_eq!(conflicts[0].local_password.expose(), "mine");
    assert_eq!(conflicts[0].remote_password.expose(), "first");
    server.state.lock().expect("state").refuse_writes = false;
    vault.resolve(&id, Keep::Local).expect("resolve");
    sync(&mut vault);
    assert_eq!(server_password(&vault, &id), "mine");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_new_item_the_server_refuses_is_kept_as_a_conflict_with_no_server_copy() {
    let server = Server::start();
    let home = dir("refused-new");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    server.go_offline(true);
    let fresh = vault.save_now(&draft("Hetzner", "Hetzner2024"), NOW).expect("queued");
    server.state.lock().expect("state").refuse_writes = true;
    server.go_offline(false);
    sync(&mut vault);
    assert!(vault.account().queue.is_empty(), "{:?}", vault.account().queue);
    let conflicts = vault.conflicts();
    assert_eq!(conflicts.len(), 1, "the refused draft is kept for the user to decide");
    assert_eq!(conflicts[0].local.summary.name, "Hetzner");
    assert_eq!(conflicts[0].local_password.expose(), "Hetzner2024");
    assert_eq!(conflicts[0].remote_password.expose(), "");
    vault.lock();
    vault.unlock(&Hidden::new(PASSWORD.into())).expect("unlock");
    assert_eq!(vault.conflicts().len(), 1, "the draft survives locking");
    server.state.lock().expect("state").refuse_writes = false;
    vault.resolve(&fresh, Keep::Local).expect("resolve");
    assert!(vault.conflicts().is_empty());
    sync(&mut vault);
    assert_eq!(names(&vault), ["Hetzner"]);
    assert_eq!(server.state.lock().expect("state").ciphers.len(), 1);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_refused_draft_dropped_in_favour_of_the_server_leaves_nothing_behind() {
    let server = Server::start();
    let home = dir("refused-drop");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    server.go_offline(true);
    let fresh = vault.save_now(&draft("Hetzner", "Hetzner2024"), NOW).expect("queued");
    server.state.lock().expect("state").refuse_writes = true;
    server.go_offline(false);
    sync(&mut vault);
    vault.resolve(&fresh, Keep::Remote).expect("resolve");
    assert!(vault.conflicts().is_empty());
    sync(&mut vault);
    assert!(names(&vault).is_empty());
    assert!(server.state.lock().expect("state").ciphers.is_empty());
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_send_keeps_its_key_in_the_link_and_only_ciphertext_on_the_server() {
    let server = Server::start();
    let home = dir("send");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let draft = glide_ipc::keychain::SendDraft {
        vault: vault.vault().id,
        name: "Wi-Fi".into(),
        text: Hidden::new("guest: hunter2".into()),
        lifetime_hours: 24,
        max_access: Some(3),
        password: None,
        hide_text: true,
        hide_email: false,
    };
    let send = vault.create_send(&draft).expect("send");
    assert_eq!(send.name, "Wi-Fi");
    assert!(send.link.starts_with(&format!("{}/#/send/access-", server.url)), "{}", send.link);
    let key = send.link.rsplit('/').next().expect("key part");
    assert_eq!(key.len(), 22, "16 secret bytes, URL-safe base64 without padding");
    let stored = serde_json::to_string(&server.state.lock().expect("state").sends).expect("json");
    assert!(!stored.contains("Wi-Fi") && !stored.contains("hunter2") && !stored.contains(key));
    assert_eq!(vault.sends().expect("sends").len(), 1);
    vault.delete_send(&send.id).expect("delete");
    assert!(vault.sends().expect("sends").is_empty());
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn an_edited_send_keeps_its_link_and_password_unless_told_otherwise() {
    let server = Server::start();
    let home = dir("send-edit");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let mut draft = glide_ipc::keychain::SendDraft {
        vault: vault.vault().id,
        name: "Wi-Fi".into(),
        text: Hidden::new("guest: hunter2".into()),
        lifetime_hours: 24,
        max_access: Some(3),
        password: Some(Hidden::new("door".into())),
        hide_text: true,
        hide_email: false,
    };
    let send = vault.create_send(&draft).expect("send");
    assert!(send.has_password);
    assert_eq!(vault.send_text(&send.id).expect("text").expose(), "guest: hunter2");

    draft.name = "Guest Wi-Fi".into();
    draft.text = Hidden::new("guest: plum-ocean".into());
    draft.max_access = Some(5);
    draft.password = None;
    let edited = vault.edit_send(&send.id, &draft, true).expect("edit");
    assert_eq!(edited.link, send.link);
    assert_eq!((edited.name.as_str(), edited.max_access, edited.has_password), ("Guest Wi-Fi", Some(5), true));
    assert_eq!(vault.send_text(&send.id).expect("text").expose(), "guest: plum-ocean");
    let stored = serde_json::to_string(&server.state.lock().expect("state").sends).expect("json");
    assert!(!stored.contains("Guest") && !stored.contains("plum-ocean"));

    let open = vault.edit_send(&send.id, &draft, false).expect("drop the password");
    assert!(!open.has_password);
    assert_eq!(vault.sends().expect("sends").len(), 1);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn changes_made_while_a_sync_runs_wait_for_the_next_one() {
    let server = Server::start();
    let home = dir("during");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let job = vault.prepare_sync(true, NOW).expect("job");
    assert!(vault.prepare_sync(true, NOW).is_none(), "one sync at a time");
    assert_eq!(vault.vault().sync, SyncState::Syncing);
    let fresh = vault.save_now(&draft("Steam", "s"), NOW).expect("queued while syncing");
    assert!(fresh.starts_with("new:"));
    let done = job.run(NOW);
    vault.apply_sync(done, NOW);
    assert_eq!(vault.account().queue.len(), 1, "the change made during the sync stays queued");
    assert_eq!(names(&vault), ["Steam"]);
    sync(&mut vault);
    assert!(vault.account().queue.is_empty());
    assert_eq!(server.state.lock().expect("state").ciphers.len(), 1);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_folder_named_offline_is_made_once_and_holds_its_items() {
    let server = Server::start();
    let home = dir("folder");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    server.go_offline(true);
    for name in ["Bank", "Tax"] {
        let draft = Draft { folder: "Money".into(), ..draft(name, "x") };
        vault.save_now(&draft, NOW).expect("queued");
    }
    assert!(vault.records().expect("records").iter().all(|record| record.folder == "Money"), "shown at once");
    server.go_offline(false);
    sync(&mut vault);
    assert!(vault.account().queue.is_empty(), "{:?}", vault.account().queue);
    assert!(vault.records().expect("records").iter().all(|record| record.folder == "Money"));
    assert_eq!(server.state.lock().expect("state").folders.len(), 1);
    let online = Draft { folder: "Travel".into(), ..draft("Rail", "x") };
    let id = vault.save_now(&online, NOW).expect("save");
    let saved = vault.records().expect("records").iter().find(|record| record.id == id).cloned().expect("item");
    assert_eq!(saved.folder, "Travel");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn an_edit_made_while_a_save_is_on_its_way_wins_without_a_clash() {
    let server = Server::start();
    let home = dir("on-its-way");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    for offline in [false, true] {
        let request = Request::Save { draft: Box::new(edit(&vault, &id, "GitLab", "second")) };
        let job = vault.start_change(&request, NOW).expect("job");
        assert!(vault.prepare_sync(true, NOW).is_none(), "no sync overtakes it");
        vault.save_now(&edit(&vault, &id, "GitLab", "third"), NOW).expect("queued");
        server.go_offline(offline);
        vault.end_change(job.run(), NOW).expect("done or queued");
        server.go_offline(false);
        assert_eq!(server_password(&vault, &id), "third");
        sync(&mut vault);
        assert!(vault.conflicts().is_empty(), "{:?}", vault.account().clashes);
        assert!(vault.account().queue.is_empty());
        assert_eq!(server_password(&vault, &id), "third");
    }
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn an_import_waits_in_the_queue_and_arrives_whole() {
    let server = Server::start();
    let home = dir("import");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let requests = server.state.lock().expect("state").requests.len();
    let drafts: Vec<Draft> = ["a", "b", "c"].map(|name| draft(name, "x")).into();
    assert_eq!(vault.save_all(&drafts, NOW), Ok(3));
    assert_eq!(server.state.lock().expect("state").requests.len(), requests, "nothing is sent under the lock");
    sync(&mut vault);
    assert_eq!(names(&vault), ["a", "b", "c"]);
    assert_eq!(server.state.lock().expect("state").ciphers.len(), 3);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_periodic_sync_leaves_an_unchanged_vault_alone_and_fetches_a_changed_one() {
    const LATER: u64 = NOW + 600;
    let server = Server::start();
    let home = dir("revision");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    sync(&mut vault);
    assert!(vault.prepare_sync(false, NOW).is_none(), "a fresh copy waits for its time");
    let file = home.join(format!("{}.json", vault.vault().id));
    std::fs::remove_file(&file).expect("account file");
    let asked = |server: &Server, from: usize| server.state.lock().expect("state").requests[from..].to_vec();

    let from = asked(&server, 0).len();
    let job = vault.prepare_sync(false, LATER).expect("stale");
    assert_eq!(vault.vault().sync, SyncState::Synced { at: NOW }, "a look at the revision is not shown");
    assert!(!vault.apply_sync(job.run(LATER), LATER), "nothing to tell the clients");
    assert_eq!(asked(&server, from), ["GET /api/accounts/revision-date"]);
    assert!(!file.exists(), "the same vault is not written again");
    assert_eq!((names(&vault), vault.vault().sync), (vec!["GitLab".to_string()], SyncState::Synced { at: LATER }));

    server.go_offline(true);
    let job = vault.prepare_sync(false, LATER + 600).expect("stale");
    assert!(vault.apply_sync(job.run(LATER + 600), LATER + 600), "going offline is news");
    let job = vault.prepare_sync(false, LATER + 1200).expect("stale");
    assert!(!vault.apply_sync(job.run(LATER + 1200), LATER + 1200), "staying offline is not");
    server.go_offline(false);

    server.state.lock().expect("state").touch(&id);
    let from = asked(&server, 0).len();
    let job = vault.prepare_sync(false, LATER + 1800).expect("stale");
    assert!(vault.apply_sync(job.run(LATER + 1800), LATER + 1800));
    assert_eq!(asked(&server, from), ["GET /api/accounts/revision-date", "GET /api/sync?excludeDomains=true"]);
    assert!(file.exists());

    let from = asked(&server, 0).len();
    let job = vault.prepare_sync(true, LATER + 1800).expect("job");
    vault.apply_sync(job.run(LATER + 1800), LATER + 1800);
    assert_eq!(asked(&server, from).len(), 2, "a sync the user asks for always reads the whole vault");
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn a_new_item_trashed_restored_and_edited_offline_leaves_the_queue_empty() {
    let server = Server::start();
    let home = dir("renamed");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    server.go_offline(true);
    let fresh = vault.save_now(&draft("Draft", "x"), NOW).expect("queued");
    vault.trash_now(&fresh, NOW).expect("trash");
    vault.restore_now(&fresh).expect("restore");
    vault.save_now(&edit(&vault, &fresh, "Kept", "y"), NOW).expect("edit");
    server.go_offline(false);
    sync(&mut vault);
    sync(&mut vault);
    assert!(vault.account().queue.is_empty(), "{:?}", vault.account().queue);
    assert_eq!(names(&vault), ["Kept"]);
    let state = server.state.lock().expect("state");
    assert_eq!(state.ciphers.len(), 1);
    assert!(state.ciphers[0]["deletedDate"].is_null(), "the restore came after the trash");
    drop(state);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn an_edit_of_an_item_changed_elsewhere_becomes_a_conflict_instead_of_an_error() {
    let server = Server::start();
    let home = dir("outdated");
    let mut vault = Bitwarden::login(&home, &login(&server), NOW).expect("login");
    let id = vault.save_now(&draft("GitLab", "first"), NOW).expect("save");
    server.state.lock().expect("state").touch(&id);
    vault.save_now(&edit(&vault, &id, "GitLab", "mine"), NOW).expect("kept for the next sync");
    assert_eq!(server_password(&vault, &id), "mine", "the edit shows at once");
    let job = vault.prepare_sync(false, NOW).expect("a sync follows at once");
    vault.apply_sync(job.run(NOW), NOW);
    let conflicts = vault.conflicts();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].local_password.expose(), "mine");
    assert_eq!(conflicts[0].remote_password.expose(), "first");
    assert!(vault.account().queue.is_empty());

    server.state.lock().expect("state").refuse_writes = true;
    let refused = vault.save_now(&edit(&vault, &id, "GitLab", "again"), NOW);
    assert!(matches!(refused, Err(Fault::Failed(_))), "any other refusal is reported");
    assert!(vault.prepare_sync(false, NOW).is_some(), "and the item is read again");
    let _ = std::fs::remove_dir_all(home);
}
