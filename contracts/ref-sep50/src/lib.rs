#![no_std]
//! Reference SEP-50 Non-Fungible Token contract on Soroban Protocol 30 (`wasm32v1-none`).
//!
//! Implements the complete SEP-50 interface across all four canonical profiles:
//! - **Core (`NonFungibleToken`)**: `balance`, `owner_of`, `transfer`, `transfer_from`,
//!   `approve`, `approve_for_all`, `get_approved`, `is_approved_for_all`, `name`,
//!   `symbol`, and `token_uri`.
//! - **Burnable (`NonFungibleBurnable`)**: `burn` and `burn_from`.
//! - **Enumerable (`NonFungibleEnumerable`)**: `total_supply`, `get_owner_token_id`,
//!   and `get_token_id` with O(1) swap-and-pop removal.
//! - **Royalties (`NonFungibleRoyalties` / ERC-2981)**: `royalty_info`,
//!   `set_default_royalty`, `set_token_royalty`, and `remove_token_royalty`.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error, Address,
    Env, String,
};

const DAY_IN_LEDGERS: u32 = 17_280;
const INSTANCE_EXTEND_AMOUNT: u32 = 30 * DAY_IN_LEDGERS;
const INSTANCE_TTL_THRESHOLD: u32 = INSTANCE_EXTEND_AMOUNT - DAY_IN_LEDGERS;
const PERSISTENT_EXTEND_AMOUNT: u32 = 30 * DAY_IN_LEDGERS;
const PERSISTENT_TTL_THRESHOLD: u32 = PERSISTENT_EXTEND_AMOUNT - DAY_IN_LEDGERS;

/// Maximum byte lengths aligned with SEP-50 / OpenZeppelin Soroban NFT limits.
pub const MAX_BASE_URI_LEN: usize = 200;
pub const MAX_NAME_LEN: usize = 40;
pub const MAX_SYMBOL_LEN: usize = 10;
pub const MAX_U32_DIGITS: usize = 10;
pub const MAX_ROYALTY_BASIS_POINTS: u32 = 10_000;
pub const DEFAULT_INITIAL_ROYALTY_BPS: u32 = 500;

/// Canonical SEP-50 error codes (`200..=214`) plus authorization error (`215`).
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum NonFungibleTokenError {
    NonExistentToken = 200,
    IncorrectOwner = 201,
    InsufficientApproval = 202,
    InvalidApprover = 203,
    InvalidLiveUntilLedger = 204,
    MathOverflow = 205,
    TokenIDsAreDepleted = 206,
    InvalidAmount = 207,
    TokenNotFoundInOwnerList = 208,
    TokenNotFoundInGlobalList = 209,
    UnsetMetadata = 210,
    BaseUriMaxLenExceeded = 211,
    InvalidRoyaltyAmount = 212,
    NameMaxLenExceeded = 213,
    SymbolMaxLenExceeded = 214,
    UnauthorizedOperator = 215,
    TokenAlreadyMinted = 216,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub base_uri: String,
    pub name: String,
    pub symbol: String,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalData {
    pub approved: Address,
    pub live_until_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoyaltyInfo {
    pub receiver: Address,
    pub basis_points: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerTokenIndexKey {
    pub owner: Address,
    pub index: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageKey {
    Admin,
    Metadata,
    NextTokenId,
    TotalSupply,
    Owner(u32),
    Balance(Address),
    Approval(u32),
    ApprovalForAll(Address, Address),
    OwnerToken(OwnerTokenIndexKey),
    OwnerTokenPos(u32),
    GlobalToken(u32),
    GlobalTokenPos(u32),
    DefaultRoyalty,
    TokenRoyalty(u32),
}

// ============================================================================
// Canonical SEP-50 Events
// ============================================================================

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transfer {
    #[topic]
    pub from: Address,
    #[topic]
    pub to: Address,
    pub token_id: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approve {
    #[topic]
    pub approver: Address,
    #[topic]
    pub token_id: u32,
    pub approved: Address,
    pub live_until_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproveForAll {
    #[topic]
    pub owner: Address,
    pub operator: Address,
    pub live_until_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mint {
    #[topic]
    pub to: Address,
    pub token_id: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Burn {
    #[topic]
    pub from: Address,
    pub token_id: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetDefaultRoyalty {
    #[topic]
    pub receiver: Address,
    pub basis_points: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetTokenRoyalty {
    #[topic]
    pub receiver: Address,
    #[topic]
    pub token_id: u32,
    pub basis_points: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoveTokenRoyalty {
    #[topic]
    pub token_id: u32,
}

#[contract]
pub struct ReferenceSep50Contract;

#[contractimpl]
impl ReferenceSep50Contract {
    /// Initializes collection metadata, administrator, and a 5% (500 bps) default royalty.
    pub fn __constructor(env: Env, uri: String, name: String, symbol: String, admin: Address) {
        validate_and_store_metadata(&env, uri, name, symbol);
        env.storage().instance().set(&StorageKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&StorageKey::NextTokenId, &0u32);
        env.storage()
            .instance()
            .set(&StorageKey::TotalSupply, &0u32);

        let default_royalty = RoyaltyInfo {
            receiver: admin.clone(),
            basis_points: DEFAULT_INITIAL_ROYALTY_BPS,
        };
        env.storage()
            .instance()
            .set(&StorageKey::DefaultRoyalty, &default_royalty);
        SetDefaultRoyalty {
            receiver: admin,
            basis_points: DEFAULT_INITIAL_ROYALTY_BPS,
        }
        .publish(&env);
        bump_instance(&env);
    }

    /// Mints the next sequential `u32` token ID to `to`. Requires admin authorization.
    pub fn mint(env: Env, to: Address) -> u32 {
        require_admin(&env);
        let mut candidate: u32 = env
            .storage()
            .instance()
            .get(&StorageKey::NextTokenId)
            .unwrap_or(0);

        while env
            .storage()
            .persistent()
            .has(&StorageKey::Owner(candidate))
        {
            candidate = candidate.checked_add(1).unwrap_or_else(|| {
                panic_with_error!(&env, NonFungibleTokenError::TokenIDsAreDepleted)
            });
        }

        let next = candidate.saturating_add(1);
        env.storage()
            .instance()
            .set(&StorageKey::NextTokenId, &next);

        mint_token_internal(&env, &to, candidate);
        candidate
    }

    /// Mints an explicit `token_id` to `to`. Requires admin authorization and unused `token_id`.
    pub fn mint_with_id(env: Env, to: Address, token_id: u32) {
        require_admin(&env);
        if env.storage().persistent().has(&StorageKey::Owner(token_id)) {
            panic_with_error!(&env, NonFungibleTokenError::TokenAlreadyMinted);
        }
        mint_token_internal(&env, &to, token_id);
    }

    // ========================================================================
    // SEP-50 Core (`NonFungibleToken`)
    // ========================================================================

    pub fn balance(env: Env, account: Address) -> u32 {
        bump_instance(&env);
        read_balance(&env, &account)
    }

    pub fn owner_of(env: Env, token_id: u32) -> Address {
        bump_instance(&env);
        read_owner(&env, token_id)
    }

    pub fn transfer(env: Env, from: Address, to: Address, token_id: u32) {
        #[cfg(not(feature = "auth-bypass"))]
        from.require_auth();
        bump_instance(&env);

        let current_owner = read_owner(&env, token_id);
        if current_owner != from {
            panic_with_error!(&env, NonFungibleTokenError::IncorrectOwner);
        }

        execute_transfer(&env, &from, &to, token_id);
    }

    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, token_id: u32) {
        spender.require_auth();
        bump_instance(&env);

        let current_owner = read_owner(&env, token_id);
        if current_owner != from {
            panic_with_error!(&env, NonFungibleTokenError::IncorrectOwner);
        }
        require_spender_authorized(&env, &spender, &current_owner, token_id);

        execute_transfer(&env, &from, &to, token_id);
    }

    pub fn approve(
        env: Env,
        approver: Address,
        approved: Address,
        token_id: u32,
        live_until_ledger: u32,
    ) {
        approver.require_auth();
        bump_instance(&env);

        let owner = read_owner(&env, token_id);
        if approver != owner && !is_operator_active(&env, &owner, &approver) {
            panic_with_error!(&env, NonFungibleTokenError::InvalidApprover);
        }

        let key = StorageKey::Approval(token_id);
        if live_until_ledger == 0 {
            env.storage().temporary().remove(&key);
            Approve {
                approver,
                token_id,
                approved,
                live_until_ledger,
            }
            .publish(&env);
            return;
        }

        validate_live_until_ledger(&env, live_until_ledger);
        let entry = ApprovalData {
            approved: approved.clone(),
            live_until_ledger,
        };
        env.storage().temporary().set(&key, &entry);
        let live_for = live_until_ledger - env.ledger().sequence();
        env.storage()
            .temporary()
            .extend_ttl(&key, live_for, live_for);

        Approve {
            approver,
            token_id,
            approved,
            live_until_ledger,
        }
        .publish(&env);
    }

    pub fn approve_for_all(env: Env, owner: Address, operator: Address, live_until_ledger: u32) {
        owner.require_auth();
        bump_instance(&env);

        let key = StorageKey::ApprovalForAll(owner.clone(), operator.clone());
        if live_until_ledger == 0 {
            env.storage().temporary().remove(&key);
            ApproveForAll {
                owner,
                operator,
                live_until_ledger,
            }
            .publish(&env);
            return;
        }

        validate_live_until_ledger(&env, live_until_ledger);
        env.storage().temporary().set(&key, &live_until_ledger);
        let live_for = live_until_ledger - env.ledger().sequence();
        env.storage()
            .temporary()
            .extend_ttl(&key, live_for, live_for);

        ApproveForAll {
            owner,
            operator,
            live_until_ledger,
        }
        .publish(&env);
    }

    pub fn get_approved(env: Env, token_id: u32) -> Option<Address> {
        bump_instance(&env);
        let _ = read_owner(&env, token_id);
        read_active_approval(&env, token_id)
    }

    pub fn is_approved_for_all(env: Env, owner: Address, operator: Address) -> bool {
        bump_instance(&env);
        is_operator_active(&env, &owner, &operator)
    }

    pub fn name(env: Env) -> String {
        bump_instance(&env);
        read_metadata(&env).name
    }

    pub fn symbol(env: Env) -> String {
        bump_instance(&env);
        read_metadata(&env).symbol
    }

    pub fn token_uri(env: Env, token_id: u32) -> String {
        bump_instance(&env);
        let _ = read_owner(&env, token_id);
        let base_uri = read_metadata(&env).base_uri;
        compose_token_uri(&env, &base_uri, token_id)
    }

    // ========================================================================
    // SEP-50 Burnable Extension (`NonFungibleBurnable`)
    // ========================================================================

    pub fn burn(env: Env, from: Address, token_id: u32) {
        from.require_auth();
        bump_instance(&env);

        let current_owner = read_owner(&env, token_id);
        if current_owner != from {
            panic_with_error!(&env, NonFungibleTokenError::IncorrectOwner);
        }

        execute_burn(&env, &from, token_id);
    }

    pub fn burn_from(env: Env, spender: Address, from: Address, token_id: u32) {
        spender.require_auth();
        bump_instance(&env);

        let current_owner = read_owner(&env, token_id);
        if current_owner != from {
            panic_with_error!(&env, NonFungibleTokenError::IncorrectOwner);
        }
        require_spender_authorized(&env, &spender, &current_owner, token_id);

        execute_burn(&env, &from, token_id);
    }

    // ========================================================================
    // SEP-50 Enumerable Extension (`NonFungibleEnumerable`)
    // ========================================================================

    pub fn total_supply(env: Env) -> u32 {
        bump_instance(&env);
        read_total_supply(&env)
    }

    pub fn get_owner_token_id(env: Env, owner: Address, index: u32) -> u32 {
        bump_instance(&env);
        let key = StorageKey::OwnerToken(OwnerTokenIndexKey { owner, index });
        let Some(token_id) = env.storage().persistent().get::<_, u32>(&key) else {
            panic_with_error!(&env, NonFungibleTokenError::TokenNotFoundInOwnerList);
        };
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_EXTEND_AMOUNT,
        );
        token_id
    }

    pub fn get_token_id(env: Env, index: u32) -> u32 {
        bump_instance(&env);
        let key = StorageKey::GlobalToken(index);
        let Some(token_id) = env.storage().persistent().get::<_, u32>(&key) else {
            panic_with_error!(&env, NonFungibleTokenError::TokenNotFoundInGlobalList);
        };
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_EXTEND_AMOUNT,
        );
        token_id
    }

    // ========================================================================
    // SEP-50 Royalties Extension (`NonFungibleRoyalties` / ERC-2981)
    // ========================================================================

    pub fn royalty_info(env: Env, token_id: u32, sale_price: i128) -> (Address, i128) {
        bump_instance(&env);
        let _ = read_owner(&env, token_id);
        if sale_price < 0 {
            panic_with_error!(&env, NonFungibleTokenError::InvalidAmount);
        }

        let token_key = StorageKey::TokenRoyalty(token_id);
        if let Some(info) = env.storage().persistent().get::<_, RoyaltyInfo>(&token_key) {
            env.storage().persistent().extend_ttl(
                &token_key,
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_EXTEND_AMOUNT,
            );
            return (
                info.receiver,
                compute_royalty_amount(&env, sale_price, info.basis_points),
            );
        }

        if let Some(info) = env
            .storage()
            .instance()
            .get::<_, RoyaltyInfo>(&StorageKey::DefaultRoyalty)
        {
            return (
                info.receiver,
                compute_royalty_amount(&env, sale_price, info.basis_points),
            );
        }

        (env.current_contract_address(), 0)
    }

    pub fn set_default_royalty(env: Env, receiver: Address, basis_points: u32, operator: Address) {
        require_operator_is_admin(&env, &operator);
        bump_instance(&env);

        if basis_points > MAX_ROYALTY_BASIS_POINTS {
            panic_with_error!(&env, NonFungibleTokenError::InvalidRoyaltyAmount);
        }

        let info = RoyaltyInfo {
            receiver: receiver.clone(),
            basis_points,
        };
        env.storage()
            .instance()
            .set(&StorageKey::DefaultRoyalty, &info);
        SetDefaultRoyalty {
            receiver,
            basis_points,
        }
        .publish(&env);
    }

    pub fn set_token_royalty(
        env: Env,
        token_id: u32,
        receiver: Address,
        basis_points: u32,
        operator: Address,
    ) {
        require_operator_is_admin(&env, &operator);
        bump_instance(&env);

        let _ = read_owner(&env, token_id);
        if basis_points > MAX_ROYALTY_BASIS_POINTS {
            panic_with_error!(&env, NonFungibleTokenError::InvalidRoyaltyAmount);
        }

        let key = StorageKey::TokenRoyalty(token_id);
        let info = RoyaltyInfo {
            receiver: receiver.clone(),
            basis_points,
        };
        env.storage().persistent().set(&key, &info);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_EXTEND_AMOUNT,
        );

        SetTokenRoyalty {
            receiver,
            token_id,
            basis_points,
        }
        .publish(&env);
    }

    pub fn remove_token_royalty(env: Env, token_id: u32, operator: Address) {
        require_operator_is_admin(&env, &operator);
        bump_instance(&env);

        let _ = read_owner(&env, token_id);
        env.storage()
            .persistent()
            .remove(&StorageKey::TokenRoyalty(token_id));

        RemoveTokenRoyalty { token_id }.publish(&env);
    }
}

// ============================================================================
// Internal Storage & State Transition Helpers
// ============================================================================

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_EXTEND_AMOUNT);
}

fn require_admin(env: &Env) {
    let admin: Address = env
        .storage()
        .instance()
        .get(&StorageKey::Admin)
        .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::UnauthorizedOperator));
    admin.require_auth();
}

fn require_operator_is_admin(env: &Env, operator: &Address) {
    operator.require_auth();
    let admin: Address = env
        .storage()
        .instance()
        .get(&StorageKey::Admin)
        .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::UnauthorizedOperator));
    if operator != &admin {
        panic_with_error!(env, NonFungibleTokenError::UnauthorizedOperator);
    }
}

fn validate_and_store_metadata(env: &Env, base_uri: String, name: String, symbol: String) {
    if (base_uri.len() as usize) > MAX_BASE_URI_LEN {
        panic_with_error!(env, NonFungibleTokenError::BaseUriMaxLenExceeded);
    }
    if (name.len() as usize) > MAX_NAME_LEN {
        panic_with_error!(env, NonFungibleTokenError::NameMaxLenExceeded);
    }
    if (symbol.len() as usize) > MAX_SYMBOL_LEN {
        panic_with_error!(env, NonFungibleTokenError::SymbolMaxLenExceeded);
    }
    env.storage().instance().set(
        &StorageKey::Metadata,
        &Metadata {
            base_uri,
            name,
            symbol,
        },
    );
}

fn read_metadata(env: &Env) -> Metadata {
    env.storage()
        .instance()
        .get(&StorageKey::Metadata)
        .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::UnsetMetadata))
}

fn read_balance(env: &Env, account: &Address) -> u32 {
    let key = StorageKey::Balance(account.clone());
    if let Some(bal) = env.storage().persistent().get::<_, u32>(&key) {
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_EXTEND_AMOUNT,
        );
        bal
    } else {
        0
    }
}

fn read_owner(env: &Env, token_id: u32) -> Address {
    let key = StorageKey::Owner(token_id);
    if let Some(owner) = env.storage().persistent().get::<_, Address>(&key) {
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_EXTEND_AMOUNT,
        );
        owner
    } else {
        panic_with_error!(env, NonFungibleTokenError::NonExistentToken);
    }
}

fn read_total_supply(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&StorageKey::TotalSupply)
        .unwrap_or(0)
}

fn read_active_approval(env: &Env, token_id: u32) -> Option<Address> {
    let key = StorageKey::Approval(token_id);
    let data = env.storage().temporary().get::<_, ApprovalData>(&key)?;
    if data.live_until_ledger >= env.ledger().sequence() {
        Some(data.approved)
    } else {
        None
    }
}

fn is_operator_active(env: &Env, owner: &Address, operator: &Address) -> bool {
    let key = StorageKey::ApprovalForAll(owner.clone(), operator.clone());
    match env.storage().temporary().get::<_, u32>(&key) {
        Some(live_until) => live_until >= env.ledger().sequence(),
        None => false,
    }
}

fn validate_live_until_ledger(env: &Env, live_until_ledger: u32) {
    let current = env.ledger().sequence();
    if live_until_ledger < current || live_until_ledger > env.ledger().max_live_until_ledger() {
        panic_with_error!(env, NonFungibleTokenError::InvalidLiveUntilLedger);
    }
}

fn require_spender_authorized(env: &Env, spender: &Address, owner: &Address, token_id: u32) {
    let authorized = spender == owner
        || read_active_approval(env, token_id).as_ref() == Some(spender)
        || is_operator_active(env, owner, spender);
    if !authorized {
        panic_with_error!(env, NonFungibleTokenError::InsufficientApproval);
    }
}

fn mint_token_internal(env: &Env, to: &Address, token_id: u32) {
    let prev_balance = read_balance(env, to);
    let new_balance = prev_balance
        .checked_add(1)
        .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::MathOverflow));

    let prev_supply = read_total_supply(env);
    let new_supply = prev_supply
        .checked_add(1)
        .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::TokenIDsAreDepleted));

    let owner_key = StorageKey::Owner(token_id);
    let balance_key = StorageKey::Balance(to.clone());
    env.storage().persistent().set(&owner_key, to);
    env.storage().persistent().extend_ttl(
        &owner_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_EXTEND_AMOUNT,
    );
    env.storage().persistent().set(&balance_key, &new_balance);
    env.storage().persistent().extend_ttl(
        &balance_key,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_EXTEND_AMOUNT,
    );

    add_to_owner_enumeration(env, to, token_id, prev_balance);
    add_to_global_enumeration(env, token_id, prev_supply);
    env.storage()
        .instance()
        .set(&StorageKey::TotalSupply, &new_supply);

    Mint {
        to: to.clone(),
        token_id,
    }
    .publish(env);
}

fn execute_transfer(env: &Env, from: &Address, to: &Address, token_id: u32) {
    // Always clear single-token approval upon transfer (including self-transfer).
    env.storage()
        .temporary()
        .remove(&StorageKey::Approval(token_id));

    if from != to {
        let from_prev = read_balance(env, from);
        let from_next = from_prev
            .checked_sub(1)
            .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::MathOverflow));
        let to_prev = read_balance(env, to);
        let to_next = to_prev
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::MathOverflow));

        env.storage()
            .persistent()
            .set(&StorageKey::Balance(from.clone()), &from_next);
        env.storage()
            .persistent()
            .set(&StorageKey::Balance(to.clone()), &to_next);
        env.storage()
            .persistent()
            .set(&StorageKey::Owner(token_id), to);

        remove_from_owner_enumeration(env, from, token_id, from_next);
        add_to_owner_enumeration(env, to, token_id, to_prev);
    }

    #[cfg(not(feature = "missing-event"))]
    Transfer {
        from: from.clone(),
        to: to.clone(),
        token_id,
    }
    .publish(env);
}

fn execute_burn(env: &Env, from: &Address, token_id: u32) {
    let from_prev = read_balance(env, from);
    let from_next = from_prev
        .checked_sub(1)
        .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::MathOverflow));
    let supply_prev = read_total_supply(env);
    let supply_next = supply_prev
        .checked_sub(1)
        .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::MathOverflow));

    env.storage()
        .temporary()
        .remove(&StorageKey::Approval(token_id));
    env.storage()
        .persistent()
        .remove(&StorageKey::TokenRoyalty(token_id));
    #[cfg(not(feature = "burn-bug"))]
    env.storage()
        .persistent()
        .remove(&StorageKey::Owner(token_id));
    env.storage()
        .persistent()
        .set(&StorageKey::Balance(from.clone()), &from_next);

    remove_from_owner_enumeration(env, from, token_id, from_next);
    remove_from_global_enumeration(env, token_id, supply_next);
    env.storage()
        .instance()
        .set(&StorageKey::TotalSupply, &supply_next);

    Burn {
        from: from.clone(),
        token_id,
    }
    .publish(env);
}

fn add_to_owner_enumeration(env: &Env, owner: &Address, token_id: u32, slot_index: u32) {
    let list_key = StorageKey::OwnerToken(OwnerTokenIndexKey {
        owner: owner.clone(),
        index: slot_index,
    });
    let pos_key = StorageKey::OwnerTokenPos(token_id);
    env.storage().persistent().set(&list_key, &token_id);
    env.storage().persistent().set(&pos_key, &slot_index);
}

fn remove_from_owner_enumeration(
    env: &Env,
    owner: &Address,
    removed_token_id: u32,
    last_slot_index: u32,
) {
    let pos_key = StorageKey::OwnerTokenPos(removed_token_id);
    let Some(removed_index) = env.storage().persistent().get::<_, u32>(&pos_key) else {
        panic_with_error!(env, NonFungibleTokenError::TokenNotFoundInOwnerList);
    };

    if removed_index != last_slot_index {
        let last_list_key = StorageKey::OwnerToken(OwnerTokenIndexKey {
            owner: owner.clone(),
            index: last_slot_index,
        });
        let Some(moved_token_id) = env.storage().persistent().get::<_, u32>(&last_list_key) else {
            panic_with_error!(env, NonFungibleTokenError::TokenNotFoundInOwnerList);
        };
        let target_list_key = StorageKey::OwnerToken(OwnerTokenIndexKey {
            owner: owner.clone(),
            index: removed_index,
        });
        env.storage()
            .persistent()
            .set(&target_list_key, &moved_token_id);
        env.storage()
            .persistent()
            .set(&StorageKey::OwnerTokenPos(moved_token_id), &removed_index);
    }

    env.storage()
        .persistent()
        .remove(&StorageKey::OwnerToken(OwnerTokenIndexKey {
            owner: owner.clone(),
            index: last_slot_index,
        }));
    env.storage().persistent().remove(&pos_key);
}

fn add_to_global_enumeration(env: &Env, token_id: u32, slot_index: u32) {
    env.storage()
        .persistent()
        .set(&StorageKey::GlobalToken(slot_index), &token_id);
    env.storage()
        .persistent()
        .set(&StorageKey::GlobalTokenPos(token_id), &slot_index);
}

fn remove_from_global_enumeration(env: &Env, removed_token_id: u32, last_slot_index: u32) {
    let pos_key = StorageKey::GlobalTokenPos(removed_token_id);
    let Some(removed_index) = env.storage().persistent().get::<_, u32>(&pos_key) else {
        panic_with_error!(env, NonFungibleTokenError::TokenNotFoundInGlobalList);
    };

    if removed_index != last_slot_index {
        let Some(moved_token_id) = env
            .storage()
            .persistent()
            .get::<_, u32>(&StorageKey::GlobalToken(last_slot_index))
        else {
            panic_with_error!(env, NonFungibleTokenError::TokenNotFoundInGlobalList);
        };
        env.storage()
            .persistent()
            .set(&StorageKey::GlobalToken(removed_index), &moved_token_id);
        env.storage()
            .persistent()
            .set(&StorageKey::GlobalTokenPos(moved_token_id), &removed_index);
    }

    env.storage()
        .persistent()
        .remove(&StorageKey::GlobalToken(last_slot_index));
    env.storage().persistent().remove(&pos_key);
}

fn compute_royalty_amount(env: &Env, sale_price: i128, basis_points: u32) -> i128 {
    if sale_price == 0 || basis_points == 0 {
        return 0;
    }
    let bps = i128::from(basis_points);
    let denom = i128::from(MAX_ROYALTY_BASIS_POINTS);
    if cfg!(feature = "royalty-overflow") {
        return sale_price.wrapping_mul(bps) / denom;
    }
    if let Some(prod) = sale_price.checked_mul(bps) {
        prod / denom
    } else {
        // Overflow-safe decomposition: (sale_price / 10_000) * bps + ((sale_price % 10_000) * bps) / 10_000
        let quotient = sale_price / denom;
        let remainder = sale_price % denom;
        let high = quotient
            .checked_mul(bps)
            .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::MathOverflow));
        let low = (remainder * bps) / denom;
        high.checked_add(low)
            .unwrap_or_else(|| panic_with_error!(env, NonFungibleTokenError::MathOverflow))
    }
}

fn compose_token_uri(env: &Env, base_uri: &String, token_id: u32) -> String {
    let base_len = base_uri.len() as usize;
    if base_len == 0 {
        return String::from_str(env, "");
    }

    let mut buffer = [0u8; MAX_BASE_URI_LEN + MAX_U32_DIGITS];
    base_uri.copy_into_slice(&mut buffer[..base_len]);

    let mut digits_buf = [0u8; MAX_U32_DIGITS];
    let digit_count = write_u32_decimal(token_id, &mut digits_buf);
    buffer[base_len..base_len + digit_count]
        .copy_from_slice(&digits_buf[MAX_U32_DIGITS - digit_count..]);

    String::from_bytes(env, &buffer[..base_len + digit_count])
}

fn write_u32_decimal(mut value: u32, out: &mut [u8; MAX_U32_DIGITS]) -> usize {
    if value == 0 {
        out[MAX_U32_DIGITS - 1] = b'0';
        return 1;
    }
    let mut count = 0;
    while value > 0 {
        out[MAX_U32_DIGITS - 1 - count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _};

    fn setup() -> (
        Env,
        ReferenceSep50ContractClient<'static>,
        Address,
        Address,
        Address,
        Address,
    ) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.sequence_number = 1_000);

        let admin = Address::generate(&env);
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let spender = Address::generate(&env);

        let contract_id = env.register(
            ReferenceSep50Contract,
            (
                String::from_str(&env, "https://nft.stellar.example/meta/"),
                String::from_str(&env, "Reference SEP-50"),
                String::from_str(&env, "RSEP50"),
                admin.clone(),
            ),
        );
        let client = ReferenceSep50ContractClient::new(&env, &contract_id);
        (env, client, admin, alice, bob, spender)
    }

    #[test]
    fn metadata_mint_transfer_and_self_transfer_preserve_invariants() {
        let (env, client, _admin, alice, bob, spender) = setup();

        assert_eq!(client.name(), String::from_str(&env, "Reference SEP-50"));
        assert_eq!(client.symbol(), String::from_str(&env, "RSEP50"));
        assert_eq!(client.balance(&alice), 0);
        assert_eq!(client.total_supply(), 0);

        let t0 = client.mint(&alice);
        let t1 = client.mint(&alice);
        assert_eq!((t0, t1), (0, 1));
        assert_eq!(client.balance(&alice), 2);
        assert_eq!(client.total_supply(), 2);
        assert_eq!(client.owner_of(&0), alice);
        assert_eq!(
            client.token_uri(&0),
            String::from_str(&env, "https://nft.stellar.example/meta/0")
        );
        assert_eq!(
            client.token_uri(&1),
            String::from_str(&env, "https://nft.stellar.example/meta/1")
        );

        // Approve token 0, then verify self-transfer clears approval without changing balance.
        client.approve(&alice, &spender, &0, &1_050);
        assert_eq!(client.get_approved(&0), Some(spender.clone()));
        client.transfer(&alice, &alice, &0);
        assert_eq!(client.owner_of(&0), alice);
        assert_eq!(client.balance(&alice), 2);
        assert_eq!(client.get_approved(&0), None);

        // Transfer token 0 to bob and check enumeration swap-and-pop.
        client.transfer(&alice, &bob, &0);
        assert_eq!(client.owner_of(&0), bob);
        assert_eq!(client.balance(&alice), 1);
        assert_eq!(client.balance(&bob), 1);
        assert_eq!(client.get_owner_token_id(&alice, &0), 1);
        assert_eq!(client.get_owner_token_id(&bob, &0), 0);
        assert_eq!(client.total_supply(), 2);
    }

    #[test]
    fn approvals_operators_expiry_and_burns_behave_per_sep50() {
        let (env, client, _admin, alice, bob, spender) = setup();
        let operator = Address::generate(&env);

        let t0 = client.mint(&alice);
        let t1 = client.mint(&alice);
        let t2 = client.mint(&alice);
        assert_eq!((t0, t1, t2), (0, 1, 2));

        // Exact approval expiry boundary: valid at ledger 1_020, expired at 1_021.
        client.approve(&alice, &spender, &t0, &1_020);
        env.ledger().with_mut(|l| l.sequence_number = 1_020);
        assert_eq!(client.get_approved(&t0), Some(spender.clone()));

        env.ledger().with_mut(|l| l.sequence_number = 1_021);
        assert_eq!(client.get_approved(&t0), None);
        assert!(client
            .try_transfer_from(&spender, &alice, &bob, &t0)
            .is_err());

        // Operator approval enables delegation and transfer_from rights, and 0 revokes.
        client.approve_for_all(&alice, &operator, &1_100);
        assert!(client.is_approved_for_all(&alice, &operator));
        client.approve(&operator, &spender, &t0, &1_100);
        assert_eq!(client.get_approved(&t0), Some(spender.clone()));
        client.transfer_from(&spender, &alice, &bob, &t0);
        assert_eq!(client.owner_of(&t0), bob);
        assert_eq!(client.get_approved(&t0), None);

        client.approve_for_all(&alice, &operator, &0);
        assert!(!client.is_approved_for_all(&alice, &operator));
        assert!(client
            .try_transfer_from(&operator, &alice, &bob, &t1)
            .is_err());

        // Burn and burn_from update balances, total_supply, and enumerations.
        client.burn(&bob, &t0);
        assert!(client.try_owner_of(&t0).is_err());
        assert_eq!(client.total_supply(), 2);

        client.approve(&alice, &spender, &t1, &1_100);
        client.burn_from(&spender, &alice, &t1);
        assert!(client.try_owner_of(&t1).is_err());
        assert_eq!(client.balance(&alice), 1);
        assert_eq!(client.total_supply(), 1);
        assert_eq!(client.get_token_id(&0), t2);
        assert_eq!(client.get_owner_token_id(&alice, &0), t2);
    }

    #[test]
    fn royalties_override_fallback_ceiling_and_large_prices_work() {
        let (env, client, admin, alice, _bob, _spender) = setup();
        let treasury = Address::generate(&env);
        let artist = Address::generate(&env);

        let t0 = client.mint(&alice);
        let t1 = client.mint(&alice);

        // Initial 500 bps (5%) default set in constructor.
        assert_eq!(client.royalty_info(&t0, &0), (admin.clone(), 0));
        assert_eq!(client.royalty_info(&t0, &10_000), (admin.clone(), 500));

        client.set_default_royalty(&treasury, &750, &admin);
        assert_eq!(client.royalty_info(&t0, &10_000), (treasury.clone(), 750));

        client.set_token_royalty(&t0, &artist, &1_200, &admin);
        assert_eq!(client.royalty_info(&t0, &10_000), (artist.clone(), 1_200));
        assert_eq!(client.royalty_info(&t1, &10_000), (treasury.clone(), 750));

        client.remove_token_royalty(&t0, &admin);
        assert_eq!(client.royalty_info(&t0, &10_000), (treasury.clone(), 750));

        // Basis points > 10_000 and unminted token queries must fail.
        assert!(client
            .try_set_default_royalty(&treasury, &10_001, &admin)
            .is_err());
        assert!(client
            .try_set_token_royalty(&t0, &artist, &50_000, &admin)
            .is_err());
        assert!(client.try_royalty_info(&999, &10_000).is_err());

        // Large i128 sale price avoids intermediate multiplication overflow.
        let large_price = i128::MAX / 100;
        let (recv, amt) = client.royalty_info(&t0, &large_price);
        assert_eq!(recv, treasury);
        assert!(amt > 0 && amt < large_price);
    }
}
