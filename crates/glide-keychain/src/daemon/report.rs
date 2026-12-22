use std::collections::HashMap;

use glide_ipc::keychain::{ItemKind, ItemRef, Report, Response, strength};

use super::Daemon;

const OLD_AFTER: u64 = 365 * 24 * 60 * 60;

impl Daemon {
    #[must_use]
    pub fn leak_hashes(&self) -> Vec<String> {
        let hashes: Vec<String> = self
            .open_records()
            .filter(|(_, record)| record.kind == ItemKind::Login && !record.password.expose().is_empty())
            .map(|(_, record)| crate::leaks::sha1_hex(&record.password_text()))
            .collect();
        self.leaks.stale(hashes.iter(), (self.clock)())
    }

    pub fn store_leaks(&mut self, found: HashMap<String, bool>) {
        let now = (self.clock)();
        self.leaks.store(found, now);
    }

    pub(super) fn check_leaks(&mut self) -> Response {
        let hashes = self.leak_hashes();
        match crate::leaks::check(&hashes, crate::leaks::fetch_range) {
            Ok(found) => {
                self.store_leaks(found);
                Response::Done
            }
            Err(message) => Response::Error { message },
        }
    }

    pub(super) fn report(&self) -> Report {
        let at = (self.clock)();
        let mut report = Report::default();
        for (provider, record) in self.open_records() {
            if record.deleted.is_some() || record.kind != ItemKind::Login || record.password.expose().is_empty() {
                continue;
            }
            report.checked += 1;
            let item = ItemRef::new(provider.vault().id, &record.id);
            if strength(&record.password_text()) <= 1 {
                report.weak.push(item.clone());
            }
            if self.leaks.leaked(&crate::leaks::sha1_hex(&record.password_text())) {
                report.leaked.push(item.clone());
            }
            if at.saturating_sub(record.modified) > OLD_AFTER {
                report.old.push(item);
            }
        }
        let mut groups: Vec<Vec<ItemRef>> = self.reuse().into_values().filter(|group| group.len() > 1).collect();
        for group in &mut groups {
            group.sort();
        }
        groups.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        report.reused = groups;
        report
    }

    pub(super) fn reuse(&self) -> HashMap<String, Vec<ItemRef>> {
        let mut seen: HashMap<String, Vec<ItemRef>> = HashMap::new();
        for (provider, record) in self.open_records() {
            if record.deleted.is_none() && record.kind == ItemKind::Login && !record.password.expose().is_empty() {
                seen.entry(record.password_text()).or_default().push(ItemRef::new(provider.vault().id, &record.id));
            }
        }
        seen
    }
}
