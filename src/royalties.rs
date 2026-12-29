//! Stateful royalty extension probes.
use super::{CheckResult, DetectedExtensions, DynamicSep50Client, ScenarioActors};

#[allow(clippy::too_many_arguments)]
pub(super) fn run_royalty_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t0: u32,
    t2: u32,
    unminted_id: u32,
    extensions: DetectedExtensions,
    has_any_royalty_mutator: bool,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // If default royalty starts at 0 and mutators are available, configure a 500 bps baseline first.
    if extensions.royalty_mutators {
        if let Ok((_, 0)) = client.royalty_info(t0, 10_000) {
            if client
                .set_default_royalty(&actors.treasury, 500, &actors.manager)
                .is_ok()
            {
                *total_events += client.last_events().len();
            }
        }
    }

    // SEP50-ROYALTY-01: Zero-price returns 0 and sale_price bounds 0 <= amount <= sale_price
    match (client.royalty_info(t0, 0), client.royalty_info(t0, 10_000)) {
        (Ok((_r0, amt_zero)), Ok((recv, amt_10k))) => {
            if amt_zero == 0 && (0..=10_000).contains(&amt_10k) {
                checks.push(CheckResult::pass(
                    "SEP50-ROYALTY-01",
                    format!(
                        "royalty_info({t0}, 0)=0 and royalty_info({t0}, 10_000)={amt_10k} within [0, 10_000] for receiver {recv:?}"
                    ),
                ));
            } else {
                checks.push(CheckResult::fail_mismatch(
                    "SEP50-ROYALTY-01",
                    "royalty_info violated zero-price or sale-price ceiling invariant",
                    "amount(0)==0 and 0 <= amount(10_000) <= 10_000",
                    format!("amount(0)={amt_zero}, amount(10_000)={amt_10k}"),
                ));
            }
        }
        (r0, r1) => checks.push(CheckResult::fail(
            "SEP50-ROYALTY-01",
            format!("royalty_info failed on existing token {t0}: zero={r0:?}, 10k={r1:?}"),
        )),
    }

    // A quote at the denominator measures the rate exactly, including zero and 100%.
    let baseline = client.royalty_info(t0, 10_000);
    let missing = client.royalty_info(unminted_id, 10_000);
    let result = match baseline {
        Ok((receiver, bps)) if (0..=10_000).contains(&bps) => {
            let mut mismatch = None;
            for price in [1, 9_999, 10_001, 25_000, i128::MAX] {
                let expected = royalty_amount(price, bps as u32).expect("validated rate and price");
                let actual = client.royalty_info(t0, price);
                if actual.as_ref() != Ok(&(receiver.clone(), expected)) {
                    mismatch = Some(format!("royalty_info({t0}, {price}) returned {actual:?}, expected receiver {receiver:?} and amount {expected}"));
                    break;
                }
            }
            if let Some(detail) = mismatch {
                Err(detail)
            } else if missing.is_ok() {
                Err(format!(
                    "royalty_info accepted unminted token {unminted_id}"
                ))
            } else {
                Ok(())
            }
        }
        actual => Err(format!("invalid royalty baseline at 10_000: {actual:?}")),
    };
    checks.push(match result {
        Ok(()) => CheckResult::pass("SEP50-ROYALTY-02", "royalty receiver and exact floor rounding matched at small prices, denominator boundaries, and i128::MAX; unminted token rejected"),
        Err(detail) => CheckResult::fail("SEP50-ROYALTY-02", detail),
    });

    if !extensions.royalty_mutators && !has_any_royalty_mutator {
        return;
    }

    // SEP50-ROYALTY-03: Per-token override and default fallback
    let set_def = client.set_default_royalty(&actors.treasury, 600, &actors.manager);
    *total_events += client.last_events().len();
    let set_tok = client.set_token_royalty(t0, &actors.artist, 1_250, &actors.manager);
    *total_events += client.last_events().len();
    let set_missing = client.set_token_royalty(unminted_id, &actors.artist, 500, &actors.manager);

    let overridden_t0 = client.royalty_info(t0, 10_000);
    let untouched_t2 = client.royalty_info(t2, 10_000);

    let rem_tok = client.remove_token_royalty(t0, &actors.manager);
    *total_events += client.last_events().len();
    let restored_t0 = client.royalty_info(t0, 10_000);

    if set_def.is_ok()
        && set_tok.is_ok()
        && set_missing.is_err()
        && overridden_t0 == Ok((actors.artist.clone(), 1_250))
        && untouched_t2 == Ok((actors.treasury.clone(), 600))
        && rem_tok.is_ok()
        && restored_t0 == Ok((actors.treasury.clone(), 600))
    {
        checks.push(CheckResult::pass(
            "SEP50-ROYALTY-03",
            "per-token royalty (1250 bps) overrode collection default (600 bps) and remove_token_royalty restored fallback",
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-ROYALTY-03",
            format!(
                "royalty override/fallback mismatch (set_def={set_def:?}, set_tok={set_tok:?}, set_missing={set_missing:?}, t0={overridden_t0:?}, t2={untouched_t2:?}, rem={rem_tok:?}, restored={restored_t0:?})"
            ),
        ));
    }

    // SEP50-ROYALTY-04: Basis-points ceiling (> 10_000 rejected, == 10_000 accepted)
    let over_default = client.set_default_royalty(&actors.treasury, 10_001, &actors.manager);
    let over_token = client.set_token_royalty(t0, &actors.artist, 25_000, &actors.manager);
    let extreme_default = client.set_default_royalty(&actors.treasury, u32::MAX, &actors.manager);
    let extreme_token = client.set_token_royalty(t0, &actors.artist, u32::MAX, &actors.manager);
    let unchanged = [t0, t2]
        .iter()
        .all(|&id| client.royalty_info(id, 10_000) == Ok((actors.treasury.clone(), 600)));

    let mut token_boundaries_ok = true;
    let mut default_boundaries_ok = true;
    for bps in [0u32, 10_000] {
        let token_set = client.set_token_royalty(t0, &actors.artist, bps, &actors.manager);
        *total_events += client.last_events().len();
        token_boundaries_ok &= token_set.is_ok()
            && client.royalty_info(t0, 10_000) == Ok((actors.artist.clone(), i128::from(bps)));
        let default_set = client.set_default_royalty(&actors.treasury, bps, &actors.manager);
        *total_events += client.last_events().len();
        default_boundaries_ok &= default_set.is_ok()
            && client.royalty_info(t2, 10_000) == Ok((actors.treasury.clone(), i128::from(bps)));
    }
    let removed = client.remove_token_royalty(t0, &actors.manager);
    *total_events += client.last_events().len();
    let restored_default = client.set_default_royalty(&actors.treasury, 600, &actors.manager);
    *total_events += client.last_events().len();
    let reset_ok = removed.is_ok()
        && restored_default.is_ok()
        && client.royalty_info(t0, 10_000) == Ok((actors.treasury.clone(), 600));

    if over_default.is_err()
        && over_token.is_err()
        && extreme_default.is_err()
        && extreme_token.is_err()
        && unchanged
        && token_boundaries_ok
        && default_boundaries_ok
        && reset_ok
    {
        checks.push(CheckResult::pass(
            "SEP50-ROYALTY-04",
            "rejected >10_000 bps in set_default_royalty and set_token_royalty while accepting both zero and exact 10_000 bps ceiling",
        ));
    } else {
        checks.push(CheckResult::fail(
            "SEP50-ROYALTY-04",
            format!(
                "royalty ceiling enforcement failed (over_default={over_default:?}, over_token={over_token:?}, unchanged={unchanged}, token_boundaries_ok={token_boundaries_ok}, default_boundaries_ok={default_boundaries_ok}, reset_ok={reset_ok}, extreme_default={extreme_default:?}, extreme_token={extreme_token:?})"
            ),
        ));
    }
}

/// Floor a nonnegative sale price times a basis-point rate without intermediate overflow.
/// Returns `None` for an invalid sale price or rate.
pub fn royalty_amount(price: i128, basis_points: u32) -> Option<i128> {
    if price < 0 || basis_points > 10_000 {
        return None;
    }
    let bps = i128::from(basis_points);
    Some((price / 10_000) * bps + ((price % 10_000) * bps) / 10_000)
}
