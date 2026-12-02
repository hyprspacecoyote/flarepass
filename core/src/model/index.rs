use std::collections::HashSet;

use crate::model::{AgentPolicy, VaultItem, VaultItemSummary, organize::SmartView, title_sort_key};

/// Pre-computed search & display record for one vault item.
/// Eliminates per-keystroke `VaultItem` cloning and `.to_ascii_lowercase()` heap allocations.
#[derive(Debug, Clone)]
struct IndexedEntry {
    summary: VaultItemSummary,
    title_lc: String,
    /// What titles sort by (`title_sort_key`).
    title_key: String,
    /// Pre-joined lowercase domains + URIs for single-pass substring search.
    domains_blob_lc: String,
    username_lc: Option<String>,
    tags_lc: Vec<String>,
    trashed: bool,
    last_used_at: Option<String>,
}

/// Zero-clone in-memory search & smart-view index for unlocked vaults.
#[derive(Debug, Default, Clone)]
pub struct VaultSearchIndex {
    entries: Vec<IndexedEntry>,
}

impl VaultSearchIndex {
    pub fn build<'a>(items: impl IntoIterator<Item = &'a VaultItem>) -> Self {
        Self::build_ranked(items, |i| i.last_used_at.clone())
    }

    /// [`Self::build`], ranking recent use by `last_used` (the desktop app adds the uses it
    /// recorded on the device to the item's own `last_used_at`).
    pub fn build_ranked<'a>(items: impl IntoIterator<Item = &'a VaultItem>, last_used: impl Fn(&VaultItem) -> Option<String>) -> Self {
        let mut entries: Vec<IndexedEntry> = items
            .into_iter()
            .map(|item| {
                let mut domains_blob = String::new();
                for d in &item.domains {
                    if !domains_blob.is_empty() {
                        domains_blob.push(' ');
                    }
                    domains_blob.push_str(&d.to_ascii_lowercase());
                }
                for u in &item.uris {
                    if !domains_blob.is_empty() {
                        domains_blob.push(' ');
                    }
                    domains_blob.push_str(&u.uri.to_ascii_lowercase());
                }
                let title_lc = item.title.to_ascii_lowercase();
                IndexedEntry {
                    summary: VaultItemSummary::from(item),
                    title_key: title_sort_key(&item.title),
                    title_lc,
                    domains_blob_lc: domains_blob,
                    username_lc: item.username.as_deref().map(|u| u.to_ascii_lowercase()),
                    tags_lc: item.tags.iter().map(|t| t.to_ascii_lowercase()).collect(),
                    trashed: item.is_trashed(),
                    last_used_at: last_used(item),
                }
            })
            .collect();

        // Pre-sort into default display order once so empty-query lookups require zero sorting.
        entries.sort_by(|a, b| {
            b.summary
                .favorite
                .cmp(&a.summary.favorite)
                .then_with(|| b.last_used_at.cmp(&a.last_used_at))
                .then_with(|| a.title_key.cmp(&b.title_key))
        });

        Self { entries }
    }

    /// Queries the pre-built index with zero `VaultItem` clones and zero per-item string allocations.
    pub fn query<'a>(
        &'a self,
        view: SmartView,
        query: &str,
        tag: Option<&str>,
        attention_ids: Option<&HashSet<&str>>,
    ) -> Vec<&'a VaultItemSummary> {
        let q = query.trim().to_ascii_lowercase();
        let tag_lc = tag.map(|t| t.to_ascii_lowercase());

        let matches_view = |e: &IndexedEntry| -> bool {
            if view == SmartView::Trash {
                return e.trashed;
            }
            if e.trashed {
                return false;
            }
            match view {
                SmartView::All => true,
                SmartView::Favorites => e.summary.favorite,
                SmartView::Preferred => e.summary.preferred_for_domain,
                SmartView::Passkeys => e.summary.passkey_count > 0,
                SmartView::Totp => e.summary.has_totp,
                SmartView::AgentAllowed => e.summary.agent_policy == AgentPolicy::Allow,
                SmartView::NeedsAttention => {
                    attention_ids.is_some_and(|set| set.contains(e.summary.id.as_str()))
                }
                SmartView::Trash => unreachable!(),
            }
        };

        let matches_tag = |e: &IndexedEntry| -> bool {
            match tag_lc.as_deref() {
                None => true,
                Some(t) => e.tags_lc.iter().any(|et| et == t),
            }
        };

        if q.is_empty() {
            return self
                .entries
                .iter()
                .filter(|e| matches_view(e) && matches_tag(e))
                .map(|e| &e.summary)
                .collect();
        }

        // Non-empty query: score in a single linear pass over pre-lowercased fields.
        let mut scored: Vec<(u8, &'a IndexedEntry)> = Vec::new();
        for e in &self.entries {
            if !matches_view(e) || !matches_tag(e) {
                continue;
            }
            let score = if e.title_lc == q {
                4
            } else if e.title_lc.starts_with(&q) {
                3
            } else if e.title_lc.contains(&q) || e.domains_blob_lc.contains(&q) {
                2
            } else if e.username_lc.as_deref().is_some_and(|u| u.contains(&q))
                || e.tags_lc.iter().any(|t| t.contains(&q))
            {
                1
            } else {
                0
            };
            if score > 0 {
                scored.push((score, e));
            }
        }

        scored.sort_by(|(sa, a), (sb, b)| {
            sb.cmp(sa)
                .then_with(|| b.summary.preferred_for_domain.cmp(&a.summary.preferred_for_domain))
                .then_with(|| b.summary.favorite.cmp(&a.summary.favorite))
                .then_with(|| a.title_key.cmp(&b.title_key))
        });

        scored.into_iter().map(|(_, e)| &e.summary).collect()
    }
}
