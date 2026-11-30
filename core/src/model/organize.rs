use std::collections::{BTreeMap, HashMap};
use serde::{Deserialize, Serialize};

use crate::health::evaluate_password_strength;
use crate::model::{AgentPolicy, ItemType, VaultItem};

pub const DEFAULT_TRASH_RETENTION_DAYS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartView {
    All,
    Favorites,
    Preferred,
    Passkeys,
    Totp,
    AgentAllowed,
    NeedsAttention,
    Trash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagCount {
    pub tag: String,
    pub count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHealthReport {
    /// Item IDs with short/weak passwords (`zxcvbn` score <= 1 or < 12 chars).
    pub weak_password_ids: Vec<String>,
    /// Groups of item IDs that reuse the exact same password (never exposes the password itself).
    pub reused_password_groups: Vec<Vec<String>>,
    /// Login item IDs that have a password but neither TOTP nor a passkey.
    pub no_2fa_ids: Vec<String>,
    /// Per-item zxcvbn strength score (0..=4) for login items with passwords.
    #[serde(default)]
    pub strength_by_item: HashMap<String, u8>,
}

/// Computes local, zero-network vault health metrics (zxcvbn weak + reused passwords + 2FA coverage)
/// across non-trashed login items.
pub fn analyze_vault_health(items: &[VaultItem]) -> VaultHealthReport {
    let mut ephemeral_cache = HashMap::new();
    analyze_vault_health_cached(items, &mut ephemeral_cache)
}

/// Same as `analyze_vault_health`, but memoizes `zxcvbn` scores by `(item_id, updated_at)`
/// so repeat calls are sub-millisecond (< 0.1 ms).
pub fn analyze_vault_health_cached(
    items: &[VaultItem],
    score_cache: &mut HashMap<(String, String), u8>,
) -> VaultHealthReport {
    let mut weak_password_ids = Vec::new();
    let mut no_2fa_ids = Vec::new();
    let mut strength_by_item = HashMap::new();
    let mut by_password: HashMap<&str, Vec<String>> = HashMap::new();

    for item in items.iter().filter(|i| !i.is_trashed()) {
        if item.item_type != ItemType::Login {
            continue;
        }
        if let Some(pw) = item.password.as_deref().filter(|p| !p.is_empty()) {
            let cache_key = (item.id.clone(), item.updated_at.clone());
            let score = if let Some(&cached) = score_cache.get(&cache_key) {
                cached
            } else {
                let mut inputs: Vec<&str> = vec![item.title.as_str()];
                if let Some(u) = item.username.as_deref() {
                    inputs.push(u);
                }
                for d in &item.domains {
                    inputs.push(d.as_str());
                }
                let s = evaluate_password_strength(pw, &inputs).score;
                score_cache.insert(cache_key, s);
                s
            };
            strength_by_item.insert(item.id.clone(), score);

            if score <= 1 || pw.chars().count() < 12 {
                weak_password_ids.push(item.id.clone());
            }
            by_password.entry(pw).or_default().push(item.id.clone());
            if item.totp.is_none() && item.passkeys.is_empty() {
                no_2fa_ids.push(item.id.clone());
            }
        }
    }

    let mut reused_password_groups: Vec<Vec<String>> = by_password
        .into_values()
        .filter(|ids| ids.len() > 1)
        .collect();
    reused_password_groups.sort_by(|a, b| b.len().cmp(&a.len()));

    VaultHealthReport {
        weak_password_ids,
        reused_password_groups,
        no_2fa_ids,
        strength_by_item,
    }
}

/// Computes sorted tag counts across non-trashed vault items for instant sidebar/filter pills.
pub fn compute_tag_counts(items: &[VaultItem]) -> Vec<TagCount> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in items.iter().filter(|i| !i.is_trashed()) {
        for tag in &item.tags {
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                *counts.entry(trimmed.to_string()).or_insert(0) += 1;
            }
        }
    }
    let mut out: Vec<TagCount> = counts
        .into_iter()
        .map(|(tag, count)| TagCount { tag, count })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.tag.cmp(&b.tag)));
    out
}

/// Filters items into one of the built-in smart views.
/// `SmartView::Trash` returns only trashed items; every other view excludes trashed items.
pub fn filter_smart_view<'a>(items: &'a [VaultItem], view: SmartView) -> Vec<&'a VaultItem> {
    if view == SmartView::Trash {
        return items.iter().filter(|i| i.is_trashed()).collect();
    }
    let active = || items.iter().filter(|i| !i.is_trashed());
    match view {
        SmartView::All => active().collect(),
        SmartView::Favorites => active().filter(|i| i.favorite).collect(),
        SmartView::Preferred => active().filter(|i| i.preferred_for_domain).collect(),
        SmartView::Passkeys => active().filter(|i| !i.passkeys.is_empty()).collect(),
        SmartView::Totp => active().filter(|i| i.totp.is_some()).collect(),
        SmartView::AgentAllowed => active()
            .filter(|i| i.agent_policy == AgentPolicy::Allow)
            .collect(),
        SmartView::NeedsAttention => {
            let health = analyze_vault_health(items);
            let mut flagged: std::collections::HashSet<&str> =
                health.weak_password_ids.iter().map(String::as_str).collect();
            for group in &health.reused_password_groups {
                for id in group {
                    flagged.insert(id.as_str());
                }
            }
            active()
                .filter(|i| flagged.contains(i.id.as_str()))
                .collect()
        }
        SmartView::Trash => unreachable!(),
    }
}

/// Returns IDs of trashed items whose `trashed_at` ISO-8601 UTC timestamp is strictly older
/// than `cutoff_iso` (lexicographic comparison works on normalized `YYYY-MM-DDTHH:MM:SSZ` UTC timestamps).
pub fn expired_trash_item_ids(items: &[VaultItem], cutoff_iso: &str) -> Vec<String> {
    items
        .iter()
        .filter_map(|i| {
            let trashed = i.trashed_at.as_deref()?;
            if trashed < cutoff_iso {
                Some(i.id.clone())
            } else {
                None
            }
        })
        .collect()
}
