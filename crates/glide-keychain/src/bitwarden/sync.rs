use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use super::api::{ApiError, list, text};
use super::session::Session;

pub const NEW_PREFIX: &str = "new:";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Pending {
    Save {
        id: String,
        body: Value,
        base: Option<String>,
        /// The encrypted name of a folder the server does not have yet; it is made before the item is sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<String>,
    },
    Trash {
        id: String,
    },
    Restore {
        id: String,
    },
    Purge {
        id: String,
    },
}

impl Pending {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Save { id, .. } | Self::Trash { id } | Self::Restore { id } | Self::Purge { id } => id,
        }
    }

    #[must_use]
    pub fn renamed(self, names: &HashMap<String, String>) -> Self {
        let rename = |id: String| names.get(&id).cloned().unwrap_or(id);
        match self {
            Self::Save { id, body, base, folder } => Self::Save { id: rename(id), body, base, folder },
            Self::Trash { id } => Self::Trash { id: rename(id) },
            Self::Restore { id } => Self::Restore { id: rename(id) },
            Self::Purge { id } => Self::Purge { id: rename(id) },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredClash {
    pub id: String,
    pub body: Value,
    pub server: Value,
}

#[must_use]
pub fn is_new(id: &str) -> bool {
    id.starts_with(NEW_PREFIX)
}

#[must_use]
pub fn normalize(queue: Vec<Pending>) -> Vec<Pending> {
    let purged_new: Vec<String> = queue
        .iter()
        .filter(|pending| matches!(pending, Pending::Purge { id } if is_new(id)))
        .map(|pending| pending.id().to_string())
        .collect();
    let mut out: Vec<Pending> = Vec::new();
    for pending in queue {
        if purged_new.iter().any(|id| id == pending.id()) {
            continue;
        }
        if let Pending::Save { id, body, base, folder } = pending {
            let earlier = out.iter().position(|known| matches!(known, Pending::Save { id: other, .. } if *other == id));
            let base = match earlier.map(|index| out.remove(index)) {
                Some(Pending::Save { base: first, .. }) => first,
                _ => base,
            };
            out.push(Pending::Save { id, body, base, folder });
        } else {
            out.push(pending);
        }
    }
    let saved: HashSet<String> = out
        .iter()
        .filter(|pending| matches!(pending, Pending::Save { .. }))
        .map(|pending| pending.id().to_string())
        .collect();
    out.retain(|pending| !is_new(pending.id()) || saved.contains(pending.id()));
    out
}

#[derive(Debug, Default)]
pub struct Flushed {
    pub kept: Vec<Pending>,
    pub clashes: Vec<StoredClash>,
    pub renamed: HashMap<String, String>,
    pub touched: HashSet<String>,
    pub pushed: usize,
    pub offline: bool,
    pub failure: Option<String>,
    pub stale: bool,
}

/// Gives a waiting save the id of its folder, making the folder on the server when `known` has none by that name.
fn place(
    session: &mut Session, pending: &mut Pending, known: &mut HashMap<String, String>, now: u64,
) -> Result<Option<Value>, ApiError> {
    let Pending::Save { body, folder: Some(sealed), .. } = pending else {
        return Ok(None);
    };
    let name = session.user().decrypt_text(sealed).map_err(|error| ApiError::Rejected(error.to_string()))?;
    let mut created = None;
    let id = if let Some(id) = known.get(&name) {
        id.clone()
    } else {
        let request = json!({ "name": sealed });
        let folder = session.call(now, |client, token| client.post("/folders", token, &request))?;
        let id = text(&folder, "id").ok_or_else(|| ApiError::Rejected("the folder was not made".into()))?.to_string();
        known.insert(name, id.clone());
        created = Some(folder);
        id
    };
    if let Some(body) = body.as_object_mut() {
        body.insert("folderId".into(), json!(id));
    }
    if let Pending::Save { folder, .. } = pending {
        *folder = None;
    }
    Ok(created)
}

/// Sends one change and returns the item as the server now has it, for the calls that answer with one.
pub fn push(session: &mut Session, pending: &Pending, now: u64) -> Result<Value, ApiError> {
    match pending {
        Pending::Save { id, body, .. } if is_new(id) => {
            session.call(now, |client, token| client.post("/ciphers", token, body))
        }
        Pending::Save { id, body, .. } => {
            session.call(now, |client, token| client.put(&format!("/ciphers/{id}"), token, Some(body)))
        }
        Pending::Trash { id } => {
            session.call(now, |client, token| client.put(&format!("/ciphers/{id}/delete"), token, None))
        }
        Pending::Restore { id } => {
            session.call(now, |client, token| client.put(&format!("/ciphers/{id}/restore"), token, None))
        }
        Pending::Purge { id } => session.call(now, |client, token| client.delete(&format!("/ciphers/{id}"), token)),
    }
}

fn by_id(server: &Value) -> HashMap<&str, &Value> {
    list(server, "ciphers").iter().filter_map(|item| Some((text(item, "id")?, item))).collect()
}

#[must_use]
pub fn rebase<S: std::hash::BuildHasher>(
    queue: Vec<Pending>, touched: &HashSet<String, S>, server: &Value,
) -> Vec<Pending> {
    let revisions = by_id(server);
    queue
        .into_iter()
        .map(|pending| match pending {
            Pending::Save { id, mut body, base: Some(_), folder } if touched.contains(&id) => {
                let current = revisions.get(id.as_str()).and_then(|item| item.get("revisionDate")).cloned();
                if let Some(object) = body.as_object_mut() {
                    object.insert("lastKnownRevisionDate".into(), current.clone().unwrap_or(Value::Null));
                }
                let base = current.as_ref().and_then(Value::as_str).map(str::to_string);
                Pending::Save { id, body, base, folder }
            }
            other => other,
        })
        .collect()
}

pub fn flush(session: &mut Session, queue: Vec<Pending>, server: &Value, now: u64) -> Flushed {
    let revisions = by_id(server);
    let mut flushed = Flushed::default();
    let mut refused: Vec<String> = Vec::new();
    let mut blocked = false;
    let mut folders: HashMap<String, String> = list(server, "folders")
        .iter()
        .filter_map(|folder| {
            let name = session.user().decrypt_text(text(folder, "name")?).ok()?;
            Some((name, text(folder, "id")?.to_string()))
        })
        .collect();
    for pending in normalize(queue) {
        let mut pending = pending.renamed(&flushed.renamed);
        if refused.iter().any(|id| id == pending.id()) {
            continue;
        }
        if flushed.offline || blocked || (is_new(pending.id()) && !matches!(pending, Pending::Save { .. })) {
            flushed.kept.push(pending);
            continue;
        }
        let placed = place(session, &mut pending, &mut folders, now);
        if placed.is_ok()
            && let Pending::Save { id, body, base: Some(base), .. } = &pending
            && let Some(current) = revisions.get(id.as_str())
            && text(current, "revisionDate") != Some(base.as_str())
        {
            flushed.clashes.push(StoredClash { id: id.clone(), body: body.clone(), server: (*current).clone() });
            continue;
        }
        match placed.and_then(|_| push(session, &pending, now)) {
            Ok(item) => {
                flushed.pushed += 1;
                let mut id = pending.id().to_string();
                if let Some(created) = text(&item, "id").filter(|_| is_new(&id)) {
                    flushed.renamed.insert(id, created.to_string());
                    id = created.to_string();
                }
                flushed.touched.insert(id);
            }
            Err(ApiError::Offline(reason)) => {
                eprintln!("glide-keychain: Bitwarden is offline ({reason})");
                flushed.offline = true;
                flushed.kept.push(pending);
            }
            Err(error @ ApiError::Rejected(_)) => {
                eprintln!("glide-keychain: a queued Bitwarden change was refused ({error})");
                if is_new(pending.id()) {
                    refused.push(pending.id().to_string());
                }
                if let Pending::Save { id, body, .. } = pending {
                    let server = revisions.get(id.as_str()).map_or(Value::Null, |current| (*current).clone());
                    flushed.clashes.push(StoredClash { id, body, server });
                }
                flushed.failure = Some(error.to_string());
            }
            Err(error) => {
                eprintln!("glide-keychain: queued Bitwarden changes wait for the account to sign in again ({error})");
                blocked = true;
                flushed.failure = Some(error.to_string());
                flushed.kept.push(pending);
            }
        }
    }
    flushed
}

#[derive(Debug)]
pub struct Fresh {
    pub revision: Option<u64>,
    pub vault: Value,
}

pub fn fetch(session: &mut Session, known: Option<u64>, now: u64) -> Result<Option<Fresh>, ApiError> {
    let revision = match session.call(now, |client, token| client.get("/accounts/revision-date", token)) {
        Ok(date) => date.as_u64(),
        Err(ApiError::Rejected(_)) => None,
        Err(error) => return Err(error),
    };
    if known.is_some() && revision == known {
        return Ok(None);
    }
    let vault = session.call(now, |client, token| client.get("/sync?excludeDomains=true", token))?;
    Ok(Some(Fresh { revision, vault }))
}

/// One change to send at once, while the daemon is not locked.
#[derive(Debug)]
pub struct ChangeJob {
    pub session: Session,
    pub pending: Pending,
    pub now: u64,
}

#[derive(Debug)]
pub struct ChangeDone {
    pub session: Session,
    pub pending: Pending,
    pub folder: Option<Value>,
    pub result: Result<Value, ApiError>,
}

impl ChangeJob {
    #[must_use]
    pub fn run(self) -> ChangeDone {
        let Self { mut session, mut pending, now } = self;
        let (folder, result) = match place(&mut session, &mut pending, &mut HashMap::new(), now) {
            Ok(folder) => (folder, push(&mut session, &pending, now)),
            Err(error) => (None, Err(error)),
        };
        ChangeDone { session, pending, folder, result }
    }
}

#[derive(Debug)]
pub struct SyncJob {
    pub session: Session,
    pub queue: Vec<Pending>,
    pub known: Option<u64>,
}

#[derive(Debug)]
pub struct SyncDone {
    pub session: Session,
    pub consumed: usize,
    pub flushed: Flushed,
    pub fresh: Result<Option<Fresh>, ApiError>,
}

impl SyncJob {
    #[must_use]
    pub fn run(self, now: u64) -> SyncDone {
        let Self { mut session, queue, known } = self;
        let consumed = queue.len();
        let mut fresh = match fetch(&mut session, known, now) {
            Ok(Some(fresh)) => fresh,
            other => return SyncDone { session, consumed: 0, flushed: Flushed::default(), fresh: other },
        };
        let mut flushed = flush(&mut session, queue, &fresh.vault, now);
        if flushed.pushed > 0 {
            match fetch(&mut session, None, now) {
                Ok(Some(again)) => fresh = again,
                _ => flushed.stale = true,
            }
        }
        SyncDone { session, consumed, flushed, fresh: Ok(Some(fresh)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn save(id: &str, base: Option<&str>, tag: u8) -> Pending {
        Pending::Save { id: id.into(), body: json!({ "tag": tag }), base: base.map(str::to_string), folder: None }
    }

    #[test]
    fn later_saves_replace_earlier_ones_but_keep_the_first_base() {
        let queue = vec![save("a", Some("r1"), 1), Pending::Trash { id: "b".into() }, save("a", Some("r2"), 2)];
        assert_eq!(normalize(queue), vec![Pending::Trash { id: "b".into() }, save("a", Some("r1"), 2)]);
    }

    #[test]
    fn a_new_item_purged_before_it_reached_the_server_leaves_nothing_behind() {
        let queue =
            vec![save("new:x", None, 1), Pending::Trash { id: "new:x".into() }, Pending::Purge { id: "new:x".into() }];
        assert!(normalize(queue).is_empty());
    }

    #[test]
    fn a_change_of_a_new_item_whose_save_is_gone_does_not_wait_for_ever() {
        let trash = Pending::Trash { id: "new:x".into() };
        let restore = Pending::Restore { id: "new:x".into() };
        assert!(normalize(vec![trash.clone(), restore.clone()]).is_empty());
        let queue = vec![trash, restore, save("new:x", None, 1)];
        assert_eq!(normalize(queue.clone()), queue, "with its save they still have a meaning");
    }

    #[test]
    fn a_save_queued_behind_a_change_this_sync_pushed_takes_the_new_server_revision_as_its_base() {
        let server = json!({ "ciphers": [{ "id": "a", "revisionDate": "r2" }, { "id": "b", "revisionDate": "r9" }] });
        let touched = HashSet::from(["a".to_string()]);
        let queue = vec![save("a", Some("r1"), 1), save("b", Some("r8"), 2), save("new:c", None, 3)];
        let rebased = rebase(queue, &touched, &server);
        let Pending::Save { base, body, .. } = &rebased[0] else { panic!("a save") };
        assert_eq!(base.as_deref(), Some("r2"));
        assert_eq!(body["lastKnownRevisionDate"], json!("r2"), "the server checks the body's revision too");
        assert_eq!(rebased[1], save("b", Some("r8"), 2), "an id this sync did not touch keeps its base");
        assert_eq!(rebased[2], save("new:c", None, 3));
    }

    #[test]
    fn a_queue_saved_before_folders_waited_in_it_still_loads() {
        let old = r#"{"op":"save","id":"a","body":{"tag":1},"base":"r1"}"#;
        assert_eq!(serde_json::from_str::<Pending>(old).expect("json"), save("a", Some("r1"), 1));
    }

    #[test]
    fn ids_follow_a_new_item_once_the_server_names_it() {
        let names = HashMap::from([("new:x".to_string(), "c9".to_string())]);
        assert_eq!(Pending::Trash { id: "new:x".into() }.renamed(&names), Pending::Trash { id: "c9".into() });
        assert_eq!(Pending::Trash { id: "c1".into() }.renamed(&names), Pending::Trash { id: "c1".into() });
    }
}
