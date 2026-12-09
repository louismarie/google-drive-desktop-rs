#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveItem {
    pub id: String,
    pub name: String,
    pub md5: String,
    #[serde(default)]
    pub trashed: bool,
}

pub fn disambiguate_local_names(items: &[DriveItem]) -> Vec<String> {
    let mut sorted: Vec<&DriveItem> = items.iter().filter(|i| !i.trashed).collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(sorted.len());
    for item in sorted {
        if used.insert(item.name.clone()) {
            out.push(item.name.clone());
        } else {
            let disamb = match item.name.rsplit_once('.') {
                Some((stem, ext)) => format!("{stem} ({}).{ext}", item.id),
                None => format!("{} ({})", item.name, item.id),
            };
            used.insert(disamb.clone());
            out.push(disamb);
        }
    }
    out
}

pub fn plan_drive_sync(
    baseline: &[DriveItem],
    local: &[DriveItem],
    remote: &[DriveItem],
) -> Vec<String> {
    let bmap: BTreeMap<&str, &DriveItem> = baseline.iter().map(|i| (i.id.as_str(), i)).collect();
    let lmap: BTreeMap<&str, &DriveItem> = local.iter().map(|i| (i.id.as_str(), i)).collect();
    let rmap: BTreeMap<&str, &DriveItem> = remote.iter().map(|i| (i.id.as_str(), i)).collect();
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    ids.extend(bmap.keys());
    ids.extend(lmap.keys());
    ids.extend(rmap.keys());

    let mut actions = Vec::new();
    for id in ids {
        match (bmap.get(id), lmap.get(id), rmap.get(id)) {
            (Some(b), Some(l), Some(r)) if r.trashed && l.md5 != b.md5 => {
                actions.push(format!("restore_or_conflict:{}", l.name));
            }
            (Some(b), Some(l), Some(r)) if r.trashed && l.md5 == b.md5 => {
                actions.push(format!("trash_local:{}", l.name));
            }
            (None, None, Some(r)) if !r.trashed => actions.push(format!("download:{}", r.name)),
            (None, Some(l), None) => actions.push(format!("upload:{}", l.name)),
            _ => {}
        }
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn disambiguated_names_are_always_unique(n in 1usize..20) {
            let items: Vec<DriveItem> = (0..n)
                .map(|i| DriveItem { id: format!("id{i}"), name: "Doc.pdf".into(), md5: "x".into(), trashed: false })
                .collect();
            let names = disambiguate_local_names(&items);
            let set: BTreeSet<_> = names.iter().collect();
            prop_assert_eq!(set.len(), n);
        }
    }
}
