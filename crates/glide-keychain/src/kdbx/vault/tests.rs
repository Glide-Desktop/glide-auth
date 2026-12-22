use super::*;
use glide_ipc::keychain::{AppLink, CardDraft, FieldDraft, ItemKind, ItemRef, Matching, Site};
use keepass::db::fields;

fn file(name: &str, password: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glide-kdbx-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("Passwords.kdbx");
    sample(&path, password);
    path
}

fn vault(path: &Path) -> KeePass {
    KeePass::new(Registered { id: "keepass-1".into(), name: "KeePass".into(), path: path.to_path_buf() })
}

pub(crate) fn sample(path: &Path, password: &str) {
    let mut config = keepass::config::DatabaseConfig::default();
    config.kdf_config = keepass::config::KdfConfig::Aes { rounds: 10 };
    let mut database = Database::with_config(config);
    database.root_mut().add_group().edit(|group| group.name = "Work".into()).add_entry().edit(|entry| {
        entry.set_unprotected(fields::TITLE, "Jira");
        entry.set_unprotected(fields::USERNAME, "artem");
        entry.set_protected(fields::PASSWORD, "first");
    });
    let mut bytes = Vec::new();
    database.save(&mut bytes, DatabaseKey::new().with_password(password)).expect("save");
    std::fs::write(path, bytes).expect("write");
}

fn reopen(path: &Path, password: &str) -> Vec<Record> {
    records(&super::super::open(&std::fs::read(path).expect("read"), password).expect("open"))
}

fn login(name: &str, password: &str) -> Draft {
    Draft {
        kind: ItemKind::Login,
        name: name.into(),
        username: "artem".into(),
        password: Some(Hidden::new(password.into())),
        folder: "Work / Git".into(),
        sites: vec![
            Site { uri: "https://github.com".into(), matching: Matching::Domain },
            Site { uri: "https://gist.github.com".into(), matching: Matching::Domain },
        ],
        apps: vec![AppLink {
            app_id: "io.github.desktop".into(),
            program: String::new(),
            name: "GitHub Desktop".into(),
        }],
        fields: vec![FieldDraft { name: "Recovery".into(), value: Hidden::new("1234".into()), hidden: true }],
        totp: Some(Hidden::new("JBSWY3DPEHPK3PXP".into())),
        notes: "notes".into(),
        favorite: true,
        ..Draft::default()
    }
}

#[test]
fn a_saved_login_is_written_into_the_file_and_read_back() {
    let path = file("save", "door");
    let mut keepass = vault(&path);
    assert_eq!(keepass.unlock(&Hidden::new("window".into())), Err(Fault::WrongPassword));
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    assert_eq!(keepass.records().expect("records").len(), 1);
    let id = keepass.save(&login("GitHub", "hunter2"), 0).expect("save");

    let records = reopen(&path, "door");
    let github = records.iter().find(|record| record.id == id).expect("saved");
    assert_eq!((github.folder.as_str(), github.password_text().as_str()), ("Work / Git", "hunter2"));
    assert_eq!(github.sites.len(), 2);
    assert_eq!(github.apps.len(), 1);
    assert_eq!(github.apps[0].app_id, "io.github.desktop");
    assert_eq!((github.fields.len(), github.fields[0].hidden), (1, true));
    assert_eq!(String::from_utf8_lossy(github.totp.expose()), "JBSWY3DPEHPK3PXP");
    assert!(github.favorite);
    assert_eq!(keepass.folders().expect("folders"), ["Work", "Work / Git"]);
}

#[test]
fn an_edit_keeps_the_old_password_in_the_entry_history() {
    let path = file("history", "door");
    let mut keepass = vault(&path);
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    let id = keepass.records().expect("records")[0].id.clone();
    let mut edit = login("Jira", "second");
    edit.item = Some(ItemRef::new("keepass-1", &id));
    edit.folder = "Work".into();
    edit.fields.clear();
    keepass.save(&edit, 0).expect("edit");
    let jira = reopen(&path, "door").into_iter().find(|record| record.id == id).expect("jira");
    assert_eq!(jira.password_text(), "second");
    assert_eq!(
        jira.history.iter().map(|past| String::from_utf8_lossy(past.secret.expose()).into_owned()).collect::<Vec<_>>(),
        ["first"]
    );
    assert!(jira.fields.is_empty());
}

#[test]
fn trash_restore_and_purge_move_entries_through_the_recycle_bin() {
    let path = file("trash", "door");
    let mut keepass = vault(&path);
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    let id = keepass.records().expect("records")[0].id.clone();
    keepass.trash(&id, 0).expect("trash");
    let trashed = reopen(&path, "door");
    assert!(trashed[0].deleted.is_some());
    keepass.restore(&id).expect("restore");
    let back = reopen(&path, "door");
    assert_eq!((back[0].deleted, back[0].folder.as_str()), (None, "Work"));
    keepass.trash(&id, 0).expect("trash again");
    keepass.purge(&id).expect("purge");
    assert!(reopen(&path, "door").is_empty());
    assert!(!keepass.folders().expect("folders").iter().any(|folder| folder.contains("Recycle")));
}

#[test]
fn a_change_made_elsewhere_is_kept_when_glide_writes() {
    let path = file("outside", "door");
    let mut keepass = vault(&path);
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    let bytes = std::fs::read(&path).expect("read");
    let mut outside = super::super::open(&bytes, "door").expect("open");
    outside.root_mut().add_entry().edit(|entry| {
        entry.set_unprotected(fields::TITLE, "Added in KeePassXC");
        entry.set_protected(fields::PASSWORD, "elsewhere");
    });
    let mut saved = Vec::new();
    outside.save(&mut saved, DatabaseKey::new().with_password("door")).expect("save");
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&path, saved).expect("write");
    keepass.save(&login("GitHub", "hunter2"), 0).expect("save");
    let names: Vec<String> = reopen(&path, "door").into_iter().map(|record| record.name).collect();
    assert!(names.contains(&"Added in KeePassXC".to_string()) && names.contains(&"GitHub".to_string()), "{names:?}");
    assert_eq!(keepass.records().expect("records").len(), 3);
}

#[test]
fn cards_and_notes_keep_their_kind() {
    let path = file("kinds", "door");
    let mut keepass = vault(&path);
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    let card = Draft {
        kind: ItemKind::Card,
        name: "Visa".into(),
        card: Some(CardDraft {
            holder: "Artem".into(),
            brand: "Visa".into(),
            number: Hidden::new("4111111111111111".into()),
            code: Hidden::new("123".into()),
            expiry: "12/30".into(),
        }),
        ..Draft::default()
    };
    let id = keepass.save(&card, 0).expect("card");
    let note = Draft { kind: ItemKind::Note, name: "Wi-Fi".into(), notes: "guest".into(), ..Draft::default() };
    keepass.save(&note, 0).expect("note");
    let records = reopen(&path, "door");
    let visa = records.iter().find(|record| record.id == id).expect("card");
    assert_eq!(visa.kind, ItemKind::Card);
    let stored = visa.card.as_ref().expect("card fields");
    assert_eq!((stored.holder.as_str(), stored.number.expose()), ("Artem", b"4111111111111111".as_slice()));
    assert!(visa.fields.is_empty(), "card fields are not shown twice");
    assert!(records.iter().any(|record| record.kind == ItemKind::Note && record.name == "Wi-Fi"));
}

#[test]
fn the_file_keeps_its_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    let path = file("mode", "door");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    let mut keepass = vault(&path);
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    keepass.save(&login("GitHub", "hunter2"), 0).expect("save");
    assert_eq!(std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777, 0o640);
    let leftovers = std::fs::read_dir(path.parent().expect("dir")).expect("dir").count();
    assert_eq!(leftovers, 1, "no temporary file is left behind");
}

#[test]
fn saving_through_a_symlinked_database_keeps_the_link_and_writes_the_real_file() {
    let real = file("linked", "door");
    let real_dir = real.parent().expect("dir").to_path_buf();
    let link_dir = real_dir.join("elsewhere");
    std::fs::create_dir_all(&link_dir).expect("link dir");
    let link = link_dir.join("Passwords.kdbx");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let mut keepass = vault(&link);
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    keepass.save(&login("GitHub", "hunter2"), 0).expect("save");
    assert!(
        std::fs::symlink_metadata(&link).expect("link meta").file_type().is_symlink(),
        "the link is not replaced by a regular file"
    );
    assert_eq!(std::fs::read_link(&link).expect("target"), real);
    let names: Vec<String> = reopen(&real, "door").into_iter().map(|record| record.name).collect();
    assert!(names.contains(&"GitHub".to_string()), "the real file received the save: {names:?}");
    assert_eq!(std::fs::read_dir(&real_dir).expect("dir").count(), 2, "the real file and the link folder only");
    assert_eq!(std::fs::read_dir(&link_dir).expect("dir").count(), 1, "no temporary file next to the link");
}

fn with_groups(name: &str, groups: &[(&str, &str)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("glide-kdbx-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("Passwords.kdbx");
    let mut config = keepass::config::DatabaseConfig::default();
    config.kdf_config = keepass::config::KdfConfig::Aes { rounds: 10 };
    let mut database = Database::with_config(config);
    for (group, title) in groups {
        database.root_mut().add_group().edit(|found| found.name = (*group).into()).add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, *title);
            entry.set_protected(fields::PASSWORD, "first");
        });
    }
    let mut bytes = Vec::new();
    database.save(&mut bytes, DatabaseKey::new().with_password("door")).expect("save");
    std::fs::write(&path, bytes).expect("write");
    path
}

fn unlocked(path: &Path) -> KeePass {
    let mut keepass = vault(path);
    keepass.unlock(&Hidden::new("door".into())).expect("unlock");
    keepass
}

fn edit_of(keepass: &KeePass, title: &str, password: &str) -> Draft {
    let record = keepass.records().expect("records").iter().find(|record| record.name == title).expect("record");
    let mut draft = login(title, password);
    draft.item = Some(ItemRef::new("keepass-1", &record.id));
    draft.folder = record.folder.clone();
    draft.fields.clear();
    draft
}

fn sorted(mut folders: Vec<String>) -> Vec<String> {
    folders.sort();
    folders
}

#[test]
fn editing_an_entry_in_a_group_named_with_a_slash_keeps_it_where_it_is() {
    let path = with_groups("slash", &[("Clients/2024", "Acme"), ("Work", "Jira")]);
    let mut keepass = unlocked(&path);
    let edit = edit_of(&keepass, "Acme", "changed");
    assert_eq!(edit.folder, "Clients/2024");
    keepass.save(&edit, 0).expect("edit");
    let acme = reopen(&path, "door").into_iter().find(|record| record.name == "Acme").expect("acme");
    assert_eq!((acme.folder.as_str(), acme.password_text().as_str()), ("Clients/2024", "changed"));
    assert_eq!(
        sorted(keepass.folders().expect("folders")),
        ["Clients/2024", "Work"],
        "no Clients / 2024 chain is created"
    );
}

#[test]
fn a_folder_picked_by_its_shown_path_resolves_to_the_existing_group() {
    let path = with_groups("pick", &[("Clients/2024", "Acme"), ("Work", "Jira")]);
    let mut keepass = unlocked(&path);
    let mut moved = edit_of(&keepass, "Jira", "second");
    moved.folder = "Clients/2024".into();
    keepass.save(&moved, 0).expect("move");
    let jira = reopen(&path, "door").into_iter().find(|record| record.name == "Jira").expect("jira");
    assert_eq!(jira.folder, "Clients/2024");
    assert_eq!(sorted(keepass.folders().expect("folders")), ["Clients/2024", "Work"], "nothing new was created");

    let mut nested = login("Quarter", "q");
    nested.folder = "Clients/2024 / Q1".into();
    keepass.save(&nested, 0).expect("nested");
    assert_eq!(
        sorted(keepass.folders().expect("folders")),
        ["Clients/2024", "Clients/2024 / Q1", "Work"],
        "a new group goes under the existing slash-named one"
    );

    let mut typed = login("Typed", "t");
    typed.folder = "Archive/Old".into();
    keepass.save(&typed, 0).expect("typed");
    assert!(keepass.folders().expect("folders").contains(&"Archive / Old".to_string()), "typed slashes still nest");
}

#[test]
fn entries_in_unnamed_or_duplicate_groups_stay_put_when_their_folder_is_unchanged() {
    let path = with_groups("twins", &[]);
    let bytes = std::fs::read(&path).expect("read");
    let mut database = super::super::open(&bytes, "door").expect("open");
    let work = database.root_mut().add_group().edit(|group| group.name = "Work".into()).id();
    let first = database.group_mut(work).expect("work").add_group().edit(|group| group.name = "Dup".into()).id();
    let second = database.group_mut(work).expect("work").add_group().edit(|group| group.name = "Dup".into()).id();
    let anonymous = database.group_mut(work).expect("work").add_group().id();
    for (group, title) in [(first, "First"), (second, "Second"), (anonymous, "Anonymous")] {
        database.group_mut(group).expect("group").add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, title);
            entry.set_protected(fields::PASSWORD, "first");
        });
    }
    let mut saved = Vec::new();
    database.save(&mut saved, DatabaseKey::new().with_password("door")).expect("save");
    std::fs::write(&path, saved).expect("write");

    let mut keepass = unlocked(&path);
    for title in ["Second", "Anonymous"] {
        let edit = edit_of(&keepass, title, "changed");
        keepass.save(&edit, 0).expect("edit");
    }
    let after = super::super::open(&std::fs::read(&path).expect("read"), "door").expect("open");
    let parent_of = |title: &str| {
        after
            .iter_all_entries()
            .find(|entry| entry.get(fields::TITLE) == Some(title))
            .map(|entry| entry.parent().id())
            .expect("entry")
    };
    assert_eq!(parent_of("First"), first);
    assert_eq!(parent_of("Second"), second, "the second Dup is not mistaken for the first");
    assert_eq!(parent_of("Anonymous"), anonymous, "an unnamed group is not mistaken for its parent");
    assert_eq!(after.root().groups().count(), 1, "no group was added");
}
