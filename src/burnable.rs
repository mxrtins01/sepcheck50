//! Stateful burn authorization and destruction probes.
use super::{has_burn_event, CheckResult, DynamicSep50Client, ScenarioActors};

pub(super) fn run_burnable_checks(
    client: &DynamicSep50Client<'_>,
    actors: &ScenarioActors,
    t2: u32,
    t3: u32,
    unminted_id: u32,
    checks: &mut Vec<CheckResult>,
    total_events: &mut usize,
) {
    // SEP50-BURN-01: Owner burn auth, balance decrement, event, and post-burn non-existence
    let pre_bal = client.balance(&actors.alice);

    client.env.mock_auths(&[]);
    let unauth_burn = client.burn(&actors.alice, t2);
    client.env.mock_all_auths();

    let wrong_owner_burn = client.burn(&actors.stranger, t2);
    let missing_burn = client.burn(&actors.alice, unminted_id);

    let rejected_burn_unchanged =
        client.balance(&actors.alice) == pre_bal && client.owner_of(t2) == Ok(actors.alice.clone());
    if !rejected_burn_unchanged {
        checks.push(CheckResult::fail(
            "SEP50-BURN-01",
            "rejected burn changed owner or balance",
        ));
    } else if unauth_burn.is_ok() {
        checks.push(CheckResult::fail(
            "SEP50-BURN-01",
            "burn succeeded without `from.require_auth()`",
        ));
    } else if wrong_owner_burn.is_ok() || missing_burn.is_ok() {
        checks.push(CheckResult::fail(
            "SEP50-BURN-01",
            format!(
                "burn accepted wrong owner or unminted token (wrong_owner={wrong_owner_burn:?}, missing={missing_burn:?})"
            ),
        ));
    } else {
        let burn_res = client.burn(&actors.alice, t2);
        let auth_ok = client.recorded_root_signer(&actors.alice, "burn");
        let events = client.last_events();
        *total_events += events.len();
        let event_ok = has_burn_event(client.env, &events, &actors.alice, t2);
        let bal_ok = pre_bal.as_ref().is_ok_and(|balance| {
            balance
                .checked_sub(1)
                .is_some_and(|expected| client.balance(&actors.alice) == Ok(expected))
        });
        let gone_ok = client.owner_of(t2).is_err() && client.token_uri(t2).is_err();
        let replay_balance = client.balance(&actors.alice);
        let replay_ok = client.burn(&actors.alice, t2).is_err()
            && client.balance(&actors.alice) == replay_balance;

        if burn_res.is_ok() && auth_ok && event_ok && bal_ok && gone_ok && replay_ok {
            checks.push(CheckResult::pass(
                "SEP50-BURN-01",
                format!(
                    "burn({t2}) enforced owner auth, decremented balance to {}, emitted burn event, and invalidated owner_of/token_uri",
                    pre_bal.unwrap_or(0).saturating_sub(1)
                ),
            ));
        } else {
            checks.push(CheckResult::fail(
                "SEP50-BURN-01",
                format!(
                    "burn defect (res={burn_res:?}, auth={auth_ok}, event={event_ok}, bal_ok={bal_ok}, gone_ok={gone_ok}, replay_ok={replay_ok})"
                ),
            ));
        }
    }

    // SEP50-BURN-02: Approved burn_from and unauthorized burn_from rejection
    let pre_bf_bal = client.balance(&actors.alice);
    let unapproved_bf = client.burn_from(&actors.stranger, &actors.alice, t3);

    let exp = client.env.ledger().sequence() + 40;
    let app_ok = client
        .approve(&actors.alice, &actors.spender, t3, exp)
        .is_ok();
    *total_events += client.last_events().len();

    client.env.mock_auths(&[]);
    let unauth_bf = client.burn_from(&actors.spender, &actors.alice, t3);
    client.env.mock_all_auths();

    let rejected_bf_unchanged = client.balance(&actors.alice) == pre_bf_bal
        && client.owner_of(t3) == Ok(actors.alice.clone())
        && client.get_approved(t3) == Ok(Some(actors.spender.clone()));
    if unapproved_bf.is_ok() || unauth_bf.is_ok() || !rejected_bf_unchanged {
        checks.push(CheckResult::fail(
            "SEP50-BURN-02",
            format!(
                "burn_from allowed unapproved caller or missing spender auth (unapproved={unapproved_bf:?}, unauth={unauth_bf:?})"
            ),
        ));
    } else {
        let bf_res = client.burn_from(&actors.spender, &actors.alice, t3);
        let auth_ok = client.recorded_root_signer(&actors.spender, "burn_from");
        let events = client.last_events();
        *total_events += events.len();
        let event_ok = has_burn_event(client.env, &events, &actors.alice, t3);
        let bal_ok = pre_bf_bal.as_ref().is_ok_and(|balance| {
            balance
                .checked_sub(1)
                .is_some_and(|expected| client.balance(&actors.alice) == Ok(expected))
        });
        let gone_ok = client.owner_of(t3).is_err() && client.token_uri(t3).is_err();
        let replay_balance = client.balance(&actors.alice);
        let replay_ok = client
            .burn_from(&actors.spender, &actors.alice, t3)
            .is_err()
            && client.balance(&actors.alice) == replay_balance;

        if app_ok && bf_res.is_ok() && auth_ok && event_ok && bal_ok && gone_ok && replay_ok {
            checks.push(CheckResult::pass(
                "SEP50-BURN-02",
                format!(
                    "burn_from({t3}) rejected unapproved spender, enforced spender auth, emitted burn event, and destroyed token"
                ),
            ));
        } else {
            checks.push(CheckResult::fail(
                "SEP50-BURN-02",
                format!(
                    "burn_from defect (app={app_ok}, res={bf_res:?}, auth={auth_ok}, event={event_ok}, bal_ok={bal_ok}, gone={gone_ok}, replay_ok={replay_ok})"
                ),
            ));
        }
    }
}
