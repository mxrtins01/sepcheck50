//! Global and per-owner enumeration probes.
use super::{DynamicSep50Client, ScenarioActors};
use std::collections::{BTreeMap, BTreeSet};

/// Verify global (`total_supply`, `get_token_id`) and owner (`get_owner_token_id`) bijection.
#[allow(clippy::mutable_key_type)] // `Address` keys compare by value; the Env is never mutated here.
pub(super) fn verify_enumeration_bijection(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    candidate_tokens: &[u32],
) -> Result<u32, String> {
    let mut live_by_owner_of = BTreeSet::new();
    let mut expected_by_owner = BTreeMap::new();
    for &tid in candidate_tokens {
        if let Ok(owner) = client.owner_of(tid) {
            live_by_owner_of.insert(tid);
            *expected_by_owner.entry(owner).or_insert(0u32) += 1;
        }
    }

    let supply = client
        .total_supply()
        .map_err(|e| format!("total_supply() failed: {e}"))?;
    if supply as usize != live_by_owner_of.len() {
        return Err(format!(
            "total_supply() returned {supply}, expected {} live tokens",
            live_by_owner_of.len()
        ));
    }

    let mut global_set = BTreeSet::new();
    for idx in 0..supply {
        let tid = client
            .get_token_id(idx)
            .map_err(|e| format!("get_token_id({idx}) failed within 0..{supply}: {e}"))?;
        if !global_set.insert(tid) {
            return Err(format!(
                "duplicate token_id {tid} in global enumeration at index {idx}"
            ));
        }
    }
    if client.get_token_id(supply).is_ok() || client.get_token_id(u32::MAX).is_ok() {
        return Err(format!(
            "get_token_id accepted an out-of-bounds index at supply={supply} or u32::MAX"
        ));
    }
    if global_set != live_by_owner_of {
        return Err(format!(
            "global enumeration {global_set:?} diverged from live tokens {live_by_owner_of:?}"
        ));
    }

    let mut union_owner_sets = BTreeSet::new();
    for holder in [
        &actors.alice,
        &actors.bob,
        &actors.spender,
        &actors.operator,
        &actors.stranger,
    ] {
        let bal = client
            .balance(holder)
            .map_err(|e| format!("balance query failed during enumeration check: {e}"))?;
        let expected = expected_by_owner.get(holder).copied().unwrap_or(0);
        if bal != expected {
            return Err(format!(
                "holder balance {bal} differs from {expected} known live tokens"
            ));
        }
        let mut local_set = BTreeSet::new();
        for idx in 0..bal {
            let tid = client
                .get_owner_token_id(holder, idx)
                .map_err(|e| format!("get_owner_token_id(idx={idx}, bal={bal}) failed: {e}"))?;
            if client.owner_of(tid).as_ref() != Ok(holder) {
                return Err(format!(
                    "get_owner_token_id returned token {tid} whose owner_of does not match holder"
                ));
            }
            if !local_set.insert(tid) || !union_owner_sets.insert(tid) {
                return Err(format!(
                    "duplicate token_id {tid} encountered across owner enumeration lists"
                ));
            }
        }
        if client.get_owner_token_id(holder, bal).is_ok()
            || client.get_owner_token_id(holder, u32::MAX).is_ok()
        {
            return Err(format!(
                "get_owner_token_id accepted an out-of-bounds index at balance={bal} or u32::MAX"
            ));
        }
    }

    if union_owner_sets != global_set {
        return Err(format!(
            "owner enumeration union {union_owner_sets:?} did not match global enumeration {global_set:?}"
        ));
    }

    Ok(supply)
}
