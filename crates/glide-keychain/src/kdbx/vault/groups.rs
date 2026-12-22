use keepass::Database;
use keepass::db::{EntryId, GroupId, Times};

use crate::kdbx::{FOLDER_SEPARATOR, placed};
use crate::provider::Fault;

const BIN_NAME: &str = "Recycle Bin";

pub(super) fn find(database: &Database, id: &str) -> Result<EntryId, Fault> {
    database
        .iter_all_entries()
        .find(|entry| entry.id().to_string() == id)
        .map(|entry| entry.id())
        .ok_or(Fault::NotFound)
}

pub(super) fn current_folder(database: &Database, entry: EntryId) -> Option<String> {
    let group = database.entry(entry)?.parent().id();
    placed(database).into_iter().find(|found| found.group == group).map(|found| found.folder)
}

fn existing_group(database: &Database, folder: &str) -> Option<GroupId> {
    placed(database).into_iter().find(|found| !found.in_bin && found.folder == folder).map(|found| found.group)
}

pub(super) fn group_for(database: &mut Database, folder: &str) -> GroupId {
    let folder = folder.trim();
    if let Some(group) = existing_group(database, folder) {
        return group;
    }
    let bin = database.recycle_bin().map(|group| group.id());
    let mut current = database.root().id();
    let names: Vec<&str> = if folder.contains(FOLDER_SEPARATOR) {
        folder.split(FOLDER_SEPARATOR).collect()
    } else {
        folder.split(['/', '\\']).collect()
    };
    for name in names.into_iter().map(str::trim).filter(|name| !name.is_empty()) {
        let existing = database.group(current).and_then(|group| {
            group.groups().find(|child| Some(child.id()) != bin && child.name.trim() == name).map(|child| child.id())
        });
        current = match existing {
            Some(id) => id,
            None => match database.group_mut(current) {
                Some(mut parent) => parent.add_group().edit(|group| group.name = name.to_string()).id(),
                None => current,
            },
        };
    }
    current
}

pub(super) fn bin_of(database: &mut Database) -> GroupId {
    if let Some(bin) = database.recycle_bin() {
        return bin.id();
    }
    let bin = database.root_mut().add_group().edit(|group| group.name = BIN_NAME.to_string()).id();
    database.meta.recyclebin_uuid = Some(bin.uuid());
    database.meta.recyclebin_enabled = Some(true);
    bin
}

pub(super) fn place(database: &mut Database, entry: EntryId, group: GroupId) -> Result<(), Fault> {
    let mut found = database.entry_mut(entry).ok_or(Fault::NotFound)?;
    if found.as_ref().parent().id() == group {
        return Ok(());
    }
    found.move_to(group).map_err(|_| Fault::NotFound)?;
    found.times.location_changed = Some(Times::now());
    Ok(())
}
