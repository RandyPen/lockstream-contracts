/// §9.1 Custody object: key-only Staker wraps an external protocol object (ADR-005).
///
/// Three structural mechanisms that permanently seal escape:
/// 1. `has key` without `store` — cannot be placed inside other objects or public_transfer'd;
/// 2. This module provides no transfer / unwrap functions — inner protocol objects are
///    one-way in; extraction/transfer must go through adapter functions
///    (adapters re-validate eligibility against KycRegistry);
/// 3. Protocol functions only accept `&mut` references — post-wrap interaction is
///    unaffected, and external code cannot obtain ownership of the inner object.
///
/// The design doc §9.1 illustrates with a single `PositionStaker { position: Position }`;
/// at the implementation layer CLMM and DLMM Positions are distinct types from different
/// packages, so they are split into ClmmPositionStaker / DlmmPositionStaker
/// (semantically identical to §9.1).
///
/// Forced-disposal boundary (ADR-009 / §6): Staker contents are in Coin form with no
/// entitlements (ADR-006), so there are no dividend-accounting fields; the object can be
/// frozen in place via the adapter's freeze check but cannot be confiscated.
///
/// Ownership constraint (INV-16, common to all adapter layers): Staker creation always
/// lands on `ctx.sender()`, **no recipient parameter** — if a recipient could be specified,
/// the creation step could transfer the economic content of an LP position to an arbitrary
/// address, bypassing the transfer rule and creating a compliance backdoor. Assets produced
/// by unwrap/close-position paths also return solely to sender (enforced by each adapter
/// module). No path exists in a Staker that changes ownership (except ADR-009 registry-layer
/// disposal).
///
/// Construction and internal access are both public(package): only adapter modules in this
/// package may create Stakers or lend out references to inner protocol objects.
module lockstream_adapters::stakers;

use cetus_clmm::position::Position as ClmmPosition;
use cetusdlmm::position::Position as DlmmPosition;
use deepbook::balance_manager::BalanceManager;
use sui::event;
use sui::table::{Self, Table};

// === Error codes (package-wide 8000 range, partitioned by module: stakers 8000–8099 /
// deepbook_adapter 8100–8199 / clmm_adapter 8200–8299 / dlmm_adapter
// 8300–8399) ===

/// This address already has a registered BalanceManagerStaker (one-per-address, see StakerDirectory)
const EBalanceManagerStakerExists: u64 = 8001;

// === Events ===

/// BalanceManagerStaker registration event (emitted after table::add; owner = ctx.sender(),
/// same source as the INV-16 registry key).
public struct BalanceManagerStakerRegistered has copy, drop {
    staker_id: ID,
    owner: address,
}

// === Global registry singleton (one-per-address constraint) ===

/// Global Staker registry table (shared singleton, created by module init).
///
/// **One-per-address constraint (BalanceManagerStaker only)**: DeepBook's BalanceManager
/// is a multi-asset custody account; one per address is the natural model. Multiple BM
/// Stakers under the same address would only fragment custody and confuse monitoring
/// reconciliation, so `deepbook_adapter::new_balance_manager` checks for duplicates before
/// creation and registers after creation; duplicate creation aborts (8001).
///
/// **Asymmetric design**: CLMM / DLMM Position Stakers are **not subject to this constraint**
/// — each Position represents an LP position in a specific price range / bin, and a single
/// user holding multiple positions is entirely legitimate (multi-range market making).
/// Enforcing uniqueness would break normal usage, so Position Stakers are not registered.
///
/// **Registry key and ownership are consistent (INV-16 coordination)**: Staker creation
/// always lands on `ctx.sender()` (no recipient parameter), and the registry key is the
/// sender — key and object ownership share the same source; there is no mismatch of
/// "registered under A, object lands at B".
///
/// **No de-registration path**: The current stakers module has no destroy/unwrap path
/// (inner protocol objects are one-way in, §9.1). Registry entries are co-lifetime with
/// the Staker, so no removal function is provided.
/// **If a Staker destroy/unwrap path is added in the future, the corresponding registry
/// entry must be removed at the same time**, otherwise that address will be permanently
/// locked out and unable to re-register.
public struct StakerDirectory has key {
    id: UID,
    /// <owner address, BalanceManagerStaker object ID>
    bm_stakers: Table<address, ID>,
}

fun init(ctx: &mut TxContext) {
    let directory = StakerDirectory {
        id: object::new(ctx),
        bm_stakers: table::new(ctx),
    };
    transfer::share_object(directory);
}

#[test_only]
public fun init_for_testing(ctx: &mut TxContext) {
    init(ctx);
}

/// Duplicate-check assertion: aborts (8001) if owner already has a registration.
/// Called by the adapter before creating the BM; fail-fast to avoid create-then-discard.
public(package) fun assert_no_balance_manager_staker(dir: &StakerDirectory, owner: address) {
    assert!(!dir.bm_stakers.contains(owner), EBalanceManagerStakerExists);
}

/// Register <owner, Staker ID> (package-internal adapter modules only; aborts 8001 if already present).
/// Emits `BalanceManagerStakerRegistered` event after registration for on-chain indexing.
public(package) fun register_balance_manager_staker(
    dir: &mut StakerDirectory,
    owner: address,
    staker_id: ID,
) {
    assert_no_balance_manager_staker(dir, owner);
    dir.bm_stakers.add(owner, staker_id);
    event::emit(BalanceManagerStakerRegistered { staker_id, owner });
}

/// Read-only view: BalanceManagerStaker ID registered under addr (none if absent; used by frontend lookup).
public fun balance_manager_staker_of(dir: &StakerDirectory, addr: address): Option<ID> {
    if (dir.bm_stakers.contains(addr)) {
        option::some(*dir.bm_stakers.borrow(addr))
    } else {
        option::none()
    }
}

// === Object model (§9.1) ===

/// Cetus CLMM position custody (CLMM instance of §9.1 PositionStaker).
public struct ClmmPositionStaker has key {
    id: UID,
    /// Cetus CLMM Position (has key, store, wrappable)
    position: ClmmPosition,
    pool_id: ID,
}

/// Cetus DLMM position custody (DLMM instance of §9.1 PositionStaker).
public struct DlmmPositionStaker has key {
    id: UID,
    /// Cetus DLMM Position (has key, store, wrappable)
    position: DlmmPosition,
    pool_id: ID,
}

/// DeepBook BalanceManager custody (§9.1: wrapped directly, not shared).
/// BM is created with `new_with_custom_owner(user, ctx)`, owner = user address —
/// `generate_proof_as_owner` is directly usable when the user signs; no TradeCap management needed.
/// **One-per-address**: globally registered via StakerDirectory; duplicate creation aborts (8001).
public struct BalanceManagerStaker has key {
    id: UID,
    /// DeepBook BalanceManager (has key, store, wrappable)
    balance_manager: BalanceManager,
}

// === Construction (package-internal adapter modules only; after creation transfer::transfer
// goes to ctx.sender(), no recipient parameter — anti-backdoor at creation, INV-16) ===

/// Wrap a CLMM Position; the Staker lands only on the caller (key-only, non-transferable thereafter).
public(package) fun wrap_clmm_position(
    position: ClmmPosition,
    pool_id: ID,
    ctx: &mut TxContext,
): ID {
    let staker = ClmmPositionStaker { id: object::new(ctx), position, pool_id };
    let staker_id = object::id(&staker);
    transfer::transfer(staker, ctx.sender());
    staker_id
}

/// Wrap a DLMM Position; the Staker lands only on the caller.
public(package) fun wrap_dlmm_position(
    position: DlmmPosition,
    pool_id: ID,
    ctx: &mut TxContext,
): ID {
    let staker = DlmmPositionStaker { id: object::new(ctx), position, pool_id };
    let staker_id = object::id(&staker);
    transfer::transfer(staker, ctx.sender());
    staker_id
}

/// Wrap a BalanceManager; the Staker lands only on the caller.
public(package) fun wrap_balance_manager(
    balance_manager: BalanceManager,
    ctx: &mut TxContext,
): ID {
    let staker = BalanceManagerStaker { id: object::new(ctx), balance_manager };
    let staker_id = object::id(&staker);
    transfer::transfer(staker, ctx.sender());
    staker_id
}

// === Inner object lending (package-internal adapter modules only; &mut only, ownership never leaves the Staker) ===

/// Lend out the CLMM Position (protocol functions only accept `&mut`, §9.1).
public(package) fun borrow_clmm_position_mut(staker: &mut ClmmPositionStaker): &mut ClmmPosition {
    &mut staker.position
}

/// Lend out the DLMM Position.
public(package) fun borrow_dlmm_position_mut(staker: &mut DlmmPositionStaker): &mut DlmmPosition {
    &mut staker.position
}

/// Lend out the BalanceManager (mutable).
public(package) fun borrow_balance_manager_mut(
    staker: &mut BalanceManagerStaker,
): &mut BalanceManager {
    &mut staker.balance_manager
}

/// Lend out the BalanceManager (read-only; adapter view for balance/ID queries).
public(package) fun borrow_balance_manager(
    staker: &BalanceManagerStaker,
): &BalanceManager {
    &staker.balance_manager
}

// === Views ===

/// Pool associated with the CLMM Staker.
public fun clmm_pool_id(staker: &ClmmPositionStaker): ID {
    staker.pool_id
}

/// Object ID of the inner Position in the CLMM Staker (used by adapter events / object-layer
/// reconciliation; read-only view, does not expose the inner object itself).
public fun clmm_position_id(staker: &ClmmPositionStaker): ID {
    object::id(&staker.position)
}

/// Pool associated with the DLMM Staker.
public fun dlmm_pool_id(staker: &DlmmPositionStaker): ID {
    staker.pool_id
}

/// Object ID of the inner Position in the DLMM Staker (used by adapter events / object-layer
/// reconciliation; read-only view, does not expose the inner object itself).
public fun dlmm_position_id(staker: &DlmmPositionStaker): ID {
    object::id(&staker.position)
}
