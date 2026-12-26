use std::collections::HashMap;

use glide_ipc::keychain::{
    Candidate, Card, Code, Detail, Field, Hidden, ItemKind, ItemRef, Request, Response, SecretKind, Summary, strength,
};

use super::Daemon;
use super::requests::failed;
use crate::bitwarden::{ChangeDone, ChangeJob};
use crate::provider::{Fault, Provider, Record};
use crate::totp::Totp;

impl Daemon {
    pub(super) fn record(&self, item: &ItemRef) -> Result<&Record, Fault> {
        self.provider(&item.vault)?.records()?.iter().find(|record| record.id == item.id).ok_or(Fault::NotFound)
    }

    pub(super) fn open_records(&self) -> impl Iterator<Item = (&dyn Provider, &Record)> {
        self.providers
            .iter()
            .filter_map(|provider| provider.records().ok().map(|records| (provider.as_ref(), records)))
            .flat_map(|(provider, records)| records.iter().map(move |record| (provider, record)))
    }

    fn summary(vault: &str, record: &Record, reuse: &HashMap<String, Vec<ItemRef>>) -> Summary {
        let password = record.password_text();
        let reused = reuse.get(&password).map_or(0, |group| group.len().saturating_sub(1)) as u32;
        Summary {
            item: ItemRef::new(vault, &record.id),
            kind: record.kind,
            name: record.name.clone(),
            username: record.username.clone(),
            folder: record.folder.clone(),
            sites: record.sites.iter().map(|site| site.uri.clone()).collect(),
            apps: record.apps.iter().map(|app| app.app_id.clone()).collect(),
            has_password: !password.is_empty(),
            has_totp: !record.totp.expose().is_empty(),
            has_passkey: !record.passkeys.is_empty(),
            favorite: record.favorite,
            created: record.created,
            modified: record.modified,
            deleted: record.deleted.is_some(),
            strength: strength(&password),
            reused,
        }
    }

    pub(super) fn items(&self) -> Vec<Summary> {
        let reuse = self.reuse();
        let mut list: Vec<Summary> =
            self.open_records().map(|(provider, record)| Self::summary(provider.id(), record, &reuse)).collect();
        list.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.item.cmp(&b.item)));
        list
    }

    pub(super) fn detail(&self, item: &ItemRef) -> Result<Detail, Fault> {
        let record = self.record(item)?;
        Ok(record_detail(&item.vault, record, &self.reuse()))
    }

    pub(super) fn secret(&self, item: &ItemRef, kind: &SecretKind) -> Result<Hidden, Fault> {
        let record = self.record(item)?;
        let secret = match kind {
            SecretKind::Password => text(&record.password),
            SecretKind::Totp => text(&record.totp),
            SecretKind::Field(name) => record
                .fields
                .iter()
                .find(|field| &field.name == name)
                .map(|field| text(&field.value))
                .ok_or(Fault::NotFound)?,
            SecretKind::FieldAt(index) => {
                record.fields.get(*index).map(|field| text(&field.value)).ok_or(Fault::NotFound)?
            }
            SecretKind::CardNumber => record.card.as_ref().map(|card| text(&card.number)).ok_or(Fault::NotFound)?,
            SecretKind::CardCode => record.card.as_ref().map(|card| text(&card.code)).ok_or(Fault::NotFound)?,
        };
        Ok(Hidden::new(secret))
    }

    pub(super) fn code(&self, item: &ItemRef) -> Result<Code, Fault> {
        let record = self.record(item)?;
        let totp = Totp::parse(&text(&record.totp)).ok_or(Fault::NotFound)?;
        let at = (self.clock)();
        Ok(Code { code: totp.code_at(at), seconds_left: totp.seconds_left(at), period: totp.period })
    }

    fn candidate(provider: &dyn Provider, record: &Record) -> Candidate {
        Candidate {
            item: ItemRef::new(provider.id(), &record.id),
            label: record.name.clone(),
            username: record.username.clone(),
            vault_name: provider.name().to_string(),
            has_totp: !record.totp.expose().is_empty(),
        }
    }

    pub(super) fn candidates(&self, program: Option<&str>, app_id: Option<&str>) -> Vec<Candidate> {
        let same = |value: &str, wanted: Option<&str>| {
            wanted.filter(|wanted| !wanted.is_empty()).is_some_and(|wanted| value.eq_ignore_ascii_case(wanted))
        };
        let mut found: Vec<(u64, Candidate)> = self
            .open_records()
            .filter(|(_, record)| {
                record.deleted.is_none()
                    && record.apps.iter().any(|app| same(&app.program, program) || same(&app.app_id, app_id))
            })
            .map(|(provider, record)| (record.modified, Self::candidate(provider, record)))
            .collect();
        found.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.item.cmp(&b.1.item)));
        found.into_iter().map(|(_, candidate)| candidate).collect()
    }

    pub(super) fn search(&self, query: &str, limit: u32) -> Vec<Candidate> {
        let query = query.trim().to_lowercase();
        let mut found: Vec<(u8, &dyn Provider, &Record)> = self
            .open_records()
            .filter(|(_, record)| record.deleted.is_none() && record.kind == ItemKind::Login)
            .filter_map(|(provider, record)| {
                let name = record.name.to_lowercase();
                let rank = if query.is_empty() {
                    2
                } else if name.starts_with(&query) {
                    0
                } else if name.contains(&query)
                    || record.username.to_lowercase().contains(&query)
                    || record.sites.iter().any(|site| site.uri.to_lowercase().contains(&query))
                {
                    1
                } else {
                    return None;
                };
                Some((rank, provider, record))
            })
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0).then(b.2.modified.cmp(&a.2.modified)).then(a.2.name.cmp(&b.2.name)));
        found.into_iter().take(limit as usize).map(|(_, provider, record)| Self::candidate(provider, record)).collect()
    }

    /// Starts a change whose server call `Service` runs without holding the daemon lock.
    pub fn begin_change(&mut self, request: &Request) -> Option<(String, ChangeJob)> {
        let vault = match request {
            Request::Save { draft } => {
                let target = if draft.vault.is_empty() { &self.default } else { &draft.vault };
                if draft.item.as_ref().is_some_and(|item| item.vault != *target) {
                    return None;
                }
                target
            }
            Request::Trash { item } | Request::Restore { item } | Request::Purge { item } => &item.vault,
            _ => return None,
        }
        .clone();
        let now = (self.clock)();
        let job = self.provider_mut(&vault).ok()?.begin_change(request, now)?;
        Some((vault, job))
    }

    pub fn finish_change(&mut self, vault: &str, saved: bool, done: ChangeDone) -> Response {
        let now = (self.clock)();
        match self.provider_mut(vault).and_then(|provider| provider.finish_change(done, now)) {
            Ok(id) if saved => Response::Saved { item: ItemRef::new(vault, id) },
            Ok(_) => Response::Done,
            Err(fault) => failed(fault),
        }
    }

    pub(super) fn save(&mut self, draft: &glide_ipc::keychain::Draft) -> Result<ItemRef, Fault> {
        let at = (self.clock)();
        let target = if draft.vault.is_empty() { self.default.clone() } else { draft.vault.clone() };
        match &draft.item {
            Some(existing) if existing.vault != target => {
                let mut record = self.record(existing)?.clone();
                if record.partial || !record.passkeys.is_empty() {
                    return Err(Fault::Unsupported);
                }
                record.apply(draft, at);
                let mut moved = crate::kdbx::draft_of(&record);
                moved.vault.clone_from(&target);
                let id = self.provider_mut(&target)?.save(&moved, at)?;
                self.provider_mut(&existing.vault)?.trash(&existing.id, at)?;
                Ok(ItemRef::new(target, id))
            }
            _ => {
                let id = self.provider_mut(&target)?.save(draft, at)?;
                Ok(ItemRef::new(target, id))
            }
        }
    }
}

fn text(secret: &crate::vault::Secret) -> String {
    String::from_utf8_lossy(secret.expose()).into_owned()
}

#[must_use]
pub(crate) fn record_detail(vault: &str, record: &Record, reuse: &HashMap<String, Vec<ItemRef>>) -> Detail {
    let card = record.card.as_ref().map(|card| {
        let number = text(&card.number);
        let digits: String = number.chars().filter(char::is_ascii_digit).collect();
        Card {
            holder: card.holder.clone(),
            brand: card.brand.clone(),
            last_digits: digits.chars().skip(digits.len().saturating_sub(4)).collect(),
            expiry: card.expiry.clone(),
        }
    });
    Detail {
        summary: Daemon::summary(vault, record, reuse),
        notes: record.notes.clone(),
        sites: record.sites.clone(),
        apps: record.apps.clone(),
        fields: record
            .fields
            .iter()
            .map(|field| Field {
                name: field.name.clone(),
                value: if field.hidden { String::new() } else { text(&field.value) },
                hidden: field.hidden,
            })
            .collect(),
        passkeys: record.passkeys.clone(),
        history: record.history.len() as u32,
        card,
        password_length: record.password_text().chars().count() as u32,
    }
}
