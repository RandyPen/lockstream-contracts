/// §6 RightsLedger (mirror ledger): shared object that maintains the rights-form
/// (Token<T>) balance for each address.
///
/// - ADR-008 feasibility rationale: every mutation path for the total Token-form balance
///   of any address flows through this package's code
///   (transfer/to_coin/from_coin/spend via policy rule, mint/burn via the issuance module,
///   join/split/keep do not change the per-address total), so the rule updates the ledger
///   in sync with approve.
/// - ADR-009 ledger-as-authority principle (option C): all rights and dispositions are
///   governed by the ledger; a Token object is merely a bearer instrument.
///   Nullify-and-reissue does not touch user-owned objects.
/// - §8.1 (ADR-013): embeds a dividend-per-share accumulator index and pending
///   settlement hooks. Design documents describe this as a "per-R field"; because
///   generic types cannot be enumerated at runtime, this module stores the index and
///   checkpoint keyed by TypeName as non-generic storage (settle_all can iterate over
///   all registered dividend assets without type parameters), with only the escrow
///   (Balance<R>) attached as a dynamic field keyed by R — semantically equivalent to
///   the documented design.
///
/// Precision and overflow (§11.2):
/// - Dividend distribution: `amount × SCALE` upper bound ≈ 1.8e19 × 1e12 ≈ 1.8e31 < u128::MAX
///   (≈ 3.4e38), so u128 intermediate values are safe.
/// - Settlement: `balance × Δacc` can exceed u128 under pathological parameters
///   (very small ledger total absorbing a very large distribution, producing a huge index),
///   so u256 intermediates are used throughout; narrowing back to u64 aborts on overflow
///   (fail loud — no silent truncation).
/// - Dust from integer division is retained in escrow and rolled into the next distribution;
///   it cannot be withdrawn (INV-2).
module lockstream::rights_ledger;

use std::type_name::{Self, TypeName};
use sui::balance::{Self, Balance};
use sui::dynamic_field as df;
use sui::table::{Self, Table};
use sui::vec_map::{Self, VecMap};
use sui::vec_set::{Self, VecSet};

// === Error codes (4000 range, §6 / §8) ===

/// Ledger balance insufficient (debit / move_balance / nullify)
const EInsufficientBalance: u64 = 4000;
/// §8.1 dividend asset type not registered
const EDividendAssetNotRegistered: u64 = 4001;
/// §8.1 dividend asset type already registered
const EDividendAssetAlreadyRegistered: u64 = 4002;
/// §8.1 ledger total supply is zero when distributing (cannot compute acc_per_share increment)
const EZeroTotalSupply: u64 = 4003;
/// §8.3 escrow balance insufficient (hard failure when the conservation invariant is violated)
const EEscrowInsufficient: u64 = 4004;
/// DIV-M1 hard cap reached: the number of registered dividend assets must stay strictly below
/// MAX_DIVIDEND_ASSETS so that settle_all stays bounded (fail loud — no silent skip)
const EDividendAssetCapExceeded: u64 = 4005;
/// DIV-M1 whitelist insert of a coin type that is already whitelisted (fail loud — no silent dedup)
const EDividendTokenAlreadyWhitelisted: u64 = 4006;
/// DIV-M1 whitelist remove of a coin type that is not whitelisted (fail loud)
const EDividendTokenNotWhitelisted: u64 = 4007;

// === Constants ===

/// §8.1 index precision factor (1e12, to prevent precision loss)
const SCALE: u128 = 1_000_000_000_000;

/// DIV-M1 hard cap on the number of distinct registered dividend assets. settle_all loops the
/// dividend_assets vector on every balance write, and move_balance (transfer) settles both the
/// sender and the recipient, so the worst case is settle_all ≤ 2·MAX = 32 settle rounds per
/// transfer — a provable bound that keeps routine transfers below the per-tx gas ceiling no
/// matter how many dividend coin types accumulate over the contract's life (the unbounded-N
/// transfer-DoS fix). This is a permanent lifetime budget on distinct dividend coin types:
/// reuse of an already-registered type is free, but no new type may be registered once at cap.
const MAX_DIVIDEND_ASSETS: u64 = 16;

// === Object model ===

/// §6 Mirror ledger; one shared object per asset.
public struct RightsLedger<phantom T> has key {
    id: UID,
    /// address → rights-form balance (the ledger registry)
    balances: Table<address, u64>,
    /// §6 supply basis: total supply as recorded in the ledger (= dividend denominator, §8.1 total rights-form amount)
    total_supply: u64,
    /// §6 nullified amounts are counted as "retired" to prevent dead Tokens from inflating object-layer supply (§11 invariants)
    retired: u64,
    /// §8.1 registered dividend asset types (the range iterated by settlement hooks)
    dividend_assets: vector<TypeName>,
    /// DIV-M1 Guardian-curated whitelist of coin types (R) permitted for distribution.
    /// dividend::distribute gates on this set, so only Guardian-approved coin types can ever
    /// enter dividend_assets — kills the malicious-Issuer junk-spam vector and, together with
    /// MAX_DIVIDEND_ASSETS, bounds settle_all. Curation (Guardian) is separated from
    /// distribution (Issuer).
    dividend_whitelist: VecSet<TypeName>,
    /// §8.1 global index (per dividend asset R): cumulative dividend per share × SCALE
    acc_per_share: Table<TypeName, u128>,
    /// §8.1 per-address settlement state (per address, per dividend asset R)
    accounts: Table<address, VecMap<TypeName, DividendAccount>>,
    // §8.1 dividend funding pool escrow: Balance<R> attached as a dynamic field keyed by EscrowKey<R>
}

/// §8.1 Per-address dividend settlement state (per dividend asset R).
public struct DividendAccount has copy, drop, store {
    /// global index at the time of the last settlement
    acc_checkpoint: u128,
    /// settled but not yet claimed
    pending: u64,
}

/// §8.1 Dynamic field key for the escrow (Balance<R>).
public struct EscrowKey<phantom R> has copy, drop, store {}

// === Creation (called by issuance template, §4) ===

/// Create a ledger and share it; returns the object ID. Called only by the issuance template.
public(package) fun create<T>(ctx: &mut TxContext): ID {
    let ledger = new<T>(ctx);
    let id = object::id(&ledger);
    transfer::share_object(ledger);
    id
}

fun new<T>(ctx: &mut TxContext): RightsLedger<T> {
    RightsLedger<T> {
        id: object::new(ctx),
        balances: table::new(ctx),
        total_supply: 0,
        retired: 0,
        dividend_assets: vector[],
        dividend_whitelist: vec_set::empty(),
        acc_per_share: table::new(ctx),
        accounts: table::new(ctx),
    }
}

// === Ledger writes (package-only: policy rules / issuance module / IPO / disposition, ADR-008) ===
// Each write function first runs the settlement hook for all registered dividend assets
// (§8.1 "piggyback settlement"), then mutates the balance —
// missing a single settlement round = permanently wrong accounts (§11).

/// Ledger credit (mint / from_coin / IPO claim).
public(package) fun credit<T>(ledger: &mut RightsLedger<T>, addr: address, amount: u64) {
    // §8.1 / INV-4: settle all dividend asset pending amounts at the old balance before writing
    settle_all(ledger, addr);
    add_balance(ledger, addr, amount);
    ledger.total_supply = ledger.total_supply + amount;
}

/// Ledger debit (burn / to_coin / spend redemption). Aborts if balance is insufficient.
public(package) fun debit<T>(ledger: &mut RightsLedger<T>, addr: address, amount: u64) {
    // §8.1 / INV-4: settle all dividend asset pending amounts at the old balance before writing
    settle_all(ledger, addr);
    sub_balance(ledger, addr, amount);
    ledger.total_supply = ledger.total_supply - amount;
}

/// Ledger transfer entry (transfer rule): sender → recipient; both sides settle first.
public(package) fun move_balance<T>(
    ledger: &mut RightsLedger<T>,
    from: address,
    to: address,
    amount: u64,
) {
    // §8.1 / INV-4: settle both sides at their old balances before writing
    settle_all(ledger, from);
    settle_all(ledger, to);
    sub_balance(ledger, from, amount);
    add_balance(ledger, to, amount);
    // inter-address transfer does not change total_supply
}

// === Forced disposition and remediation (ADR-009 option C, driven by compliance_registry::force_reissue) ===

/// §6 Nullify: first settles all dividend pending for the address (§8.2 linkage), then
/// zeroes the balance, decrements total_supply, and adds to retired. Returns the nullified amount.
/// Returns 0 when the balance is already zero (no abort: the remediation flow may only
/// need to migrate pending).
public(package) fun nullify<T>(ledger: &mut RightsLedger<T>, addr: address): u64 {
    // INV-11: force-settle pending before nullification (at the pre-nullification balance)
    settle_all(ledger, addr);
    if (!ledger.balances.contains(addr)) return 0;
    let amount = ledger.balances.remove(addr);
    ledger.total_supply = ledger.total_supply - amount;
    ledger.retired = ledger.retired + amount;
    amount
}

/// §6 Reissue credit: ledger entry after the Treasury reissues an equal amount of Tokens
/// to a specified address (same semantics as credit, split out for audit traceability).
public(package) fun reissue<T>(ledger: &mut RightsLedger<T>, addr: address, amount: u64) {
    credit(ledger, addr, amount)
}

/// §8.2 Nullify-reissue linkage: all dividend pending of the old address (settled first)
/// is transferred to the reissue address — unclaimed dividends follow the ledger.
public(package) fun move_all_pending<T>(ledger: &mut RightsLedger<T>, from: address, to: address) {
    if (from == to) return;
    // settle both sides at their current balances first (also ensures accounts entries exist for all registered assets)
    settle_all(ledger, from);
    settle_all(ledger, to);
    let assets = ledger.dividend_assets;
    if (assets.is_empty()) return;
    // two-phase approach (cannot hold two &mut borrows into the same Table simultaneously): clear from first, then merge into to
    let mut moved = vector<u64>[];
    {
        let from_accounts = ledger.accounts.borrow_mut(from);
        let mut i = 0;
        while (i < assets.length()) {
            let account = from_accounts.get_mut(&assets[i]);
            moved.push_back(account.pending);
            account.pending = 0;
            i = i + 1;
        };
    };
    let to_accounts = ledger.accounts.borrow_mut(to);
    let mut i = 0;
    while (i < assets.length()) {
        let account = to_accounts.get_mut(&assets[i]);
        account.pending = account.pending + moved[i];
        i = i + 1;
    };
}

// === Dividend index and funding pool (§8.1, driven by the dividend module) ===

/// §8.1 Register dividend asset type R: initialises the index and an empty escrow
/// (called by dividend::distribute the first time a given R is used;
/// whether registration is needed is determined by is_dividend_asset_registered).
public(package) fun register_dividend_asset<T, R>(ledger: &mut RightsLedger<T>) {
    let asset = type_name::with_defining_ids<R>();
    assert!(!ledger.acc_per_share.contains(asset), EDividendAssetAlreadyRegistered);
    // DIV-M1 load-bearing hard bound: cap the number of registered dividend assets so that
    // settle_all stays ≤ 2·MAX_DIVIDEND_ASSETS rounds per transfer (fail loud once at cap).
    assert!(ledger.dividend_assets.length() < MAX_DIVIDEND_ASSETS, EDividendAssetCapExceeded);
    ledger.dividend_assets.push_back(asset);
    ledger.acc_per_share.add(asset, 0);
    df::add(&mut ledger.id, EscrowKey<R> {}, balance::zero<R>());
}

/// DIV-M1 Add a coin type to the Guardian-curated dividend whitelist (driven by
/// dividend::whitelist_dividend_token after a Guardian-role assertion). Aborts if already
/// present (fail loud — no silent dedup). The whitelist size is kept strictly below
/// MAX_DIVIDEND_ASSETS so it can never authorize more distinct types than the registration cap
/// allows (defensive — keeps whitelist ≤ MAX too).
public(package) fun add_dividend_token<T>(ledger: &mut RightsLedger<T>, token: TypeName) {
    assert!(!ledger.dividend_whitelist.contains(&token), EDividendTokenAlreadyWhitelisted);
    assert!(ledger.dividend_whitelist.length() < MAX_DIVIDEND_ASSETS, EDividendAssetCapExceeded);
    ledger.dividend_whitelist.insert(token);
}

/// DIV-M1 Remove a coin type from the dividend whitelist (driven by
/// dividend::unwhitelist_dividend_token after a Guardian-role assertion). Aborts if absent
/// (fail loud). Already-registered assets stay in dividend_assets (settlement continuity);
/// removal only blocks future distributions of that type.
public(package) fun remove_dividend_token<T>(ledger: &mut RightsLedger<T>, token: TypeName) {
    assert!(ledger.dividend_whitelist.contains(&token), EDividendTokenNotWhitelisted);
    ledger.dividend_whitelist.remove(&token);
}

/// DIV-M1 Whether a coin type is on the Guardian-curated dividend whitelist
/// (the gate dividend::distribute checks on first and every use).
public fun is_dividend_token_whitelisted<T>(ledger: &RightsLedger<T>, token: TypeName): bool {
    ledger.dividend_whitelist.contains(&token)
}

/// §8.1 Distribute dividend: acc_per_share += amount × SCALE / total_supply;
/// the payment is merged into escrow (dust from integer truncation stays in escrow
/// and is rolled into the next distribution, §8.3).
/// Aborts with EZeroTotalSupply when total_supply is zero. Returns the updated global index.
public(package) fun add_distribution<T, R>(
    ledger: &mut RightsLedger<T>,
    payment: Balance<R>,
): u128 {
    let asset = type_name::with_defining_ids<R>();
    assert!(ledger.acc_per_share.contains(asset), EDividendAssetNotRegistered);
    // §11.2: zero denominator must abort (fail loud) — funds must not be silently absorbed
    assert!(ledger.total_supply > 0, EZeroTotalSupply);
    let amount = payment.value();
    // amount × SCALE ≤ u64::MAX × 1e12 ≈ 1.8e31 < u128::MAX (§11.2 upper bound)
    let increment = (amount as u128) * SCALE / (ledger.total_supply as u128);
    let acc = ledger.acc_per_share.borrow_mut(asset);
    *acc = *acc + increment;
    let new_acc = *acc;
    // full payment enters escrow: dust from truncating increment is retained there (INV-2)
    escrow_mut<T, R>(ledger).join(payment);
    new_acc
}

/// §8.1 Settlement hook (single-asset): pending += balance × (acc_per_share −
/// acc_checkpoint) / SCALE; advances the checkpoint. O(1), unbounded rounds.
public(package) fun settle<T, R>(ledger: &mut RightsLedger<T>, addr: address) {
    let asset = type_name::with_defining_ids<R>();
    assert!(ledger.acc_per_share.contains(asset), EDividendAssetNotRegistered);
    settle_asset(ledger, addr, asset);
}

/// §8.1 Settlement hook (full): iterates over all registered dividend assets and settles
/// the given address for each one
/// (index/checkpoint stored non-generically keyed by TypeName, no type parameters needed).
/// All ledger write functions (credit/debit/move_balance/nullify) must pass through this
/// hook before writing — missing one settlement round = permanently wrong accounts (§11).
public(package) fun settle_all<T>(ledger: &mut RightsLedger<T>, addr: address) {
    let assets = ledger.dividend_assets;
    let mut i = 0;
    while (i < assets.length()) {
        settle_asset(ledger, addr, assets[i]);
        i = i + 1;
    };
}

/// §8.2 Claim withdrawal: settle first, then zero out pending and transfer the equivalent
/// amount from escrow.
public(package) fun withdraw_pending<T, R>(
    ledger: &mut RightsLedger<T>,
    addr: address,
): Balance<R> {
    let asset = type_name::with_defining_ids<R>();
    assert!(ledger.acc_per_share.contains(asset), EDividendAssetNotRegistered);
    // settle → zero → transfer all happen within a single function (§11.2 claim idempotency)
    settle_asset(ledger, addr, asset);
    let account = ledger.accounts.borrow_mut(addr).get_mut(&asset);
    let amount = account.pending;
    account.pending = 0;
    let escrow = escrow_mut<T, R>(ledger);
    // hard failure when INV-2 is violated (on the normal path escrow ≥ Σ pending always holds)
    assert!(escrow.value() >= amount, EEscrowInsufficient);
    escrow.split(amount)
}

/// §8.2 Unclaimed sweep withdrawal (when claim_deadline is enabled): transfers funds from escrow.
/// Must not touch any address's pending or unsettled accruals (§8.3 conservation invariant);
/// the caller (dividend module) is responsible for validating the amount.
public(package) fun withdraw_escrow<T, R>(ledger: &mut RightsLedger<T>, amount: u64): Balance<R> {
    let asset = type_name::with_defining_ids<R>();
    assert!(ledger.acc_per_share.contains(asset), EDividendAssetNotRegistered);
    let escrow = escrow_mut<T, R>(ledger);
    assert!(escrow.value() >= amount, EEscrowInsufficient);
    escrow.split(amount)
}

// === Internal ===

/// Credit balance (addr must have been settled before this call, INV-4).
fun add_balance<T>(ledger: &mut RightsLedger<T>, addr: address, amount: u64) {
    if (!ledger.balances.contains(addr)) {
        ledger.balances.add(addr, 0);
    };
    let bal = ledger.balances.borrow_mut(addr);
    *bal = *bal + amount;
}

/// Debit balance (addr must have been settled before this call, INV-4). Aborts if insufficient.
fun sub_balance<T>(ledger: &mut RightsLedger<T>, addr: address, amount: u64) {
    if (amount == 0) return;
    assert!(ledger.balances.contains(addr), EInsufficientBalance);
    let bal = ledger.balances.borrow_mut(addr);
    assert!(*bal >= amount, EInsufficientBalance);
    *bal = *bal - amount;
}

/// Core single-asset settlement: pending += balance × Δacc / SCALE (u256 intermediate, §11.2);
/// checkpoint is advanced to the current global index. When the per-address entry is absent
/// it is created with checkpoint = 0 semantics
/// (the index is always 0 at registration time, equivalent to "held since registration").
fun settle_asset<T>(ledger: &mut RightsLedger<T>, addr: address, asset: TypeName) {
    let acc = *ledger.acc_per_share.borrow(asset);
    let bal = if (ledger.balances.contains(addr)) {
        *ledger.balances.borrow(addr)
    } else {
        0
    };
    if (!ledger.accounts.contains(addr)) {
        ledger.accounts.add(addr, vec_map::empty());
    };
    let accounts = ledger.accounts.borrow_mut(addr);
    if (!accounts.contains(&asset)) {
        accounts.insert(asset, DividendAccount { acc_checkpoint: 0, pending: 0 });
    };
    let account = accounts.get_mut(&asset);
    // INV-3: acc is monotonically non-decreasing and checkpoint ≤ acc, so delta is non-negative
    let delta = acc - account.acc_checkpoint;
    if (delta > 0 && bal > 0) {
        // u256 intermediate prevents balance × Δacc overflow (§11.2);
        // narrowing back to u64 aborts on overflow (cannot happen when INV-2 holds)
        let accrued = ((bal as u256) * (delta as u256) / (SCALE as u256)) as u64;
        account.pending = account.pending + accrued;
    };
    account.acc_checkpoint = acc;
}

/// Mutable borrow of the escrow (Balance<R> dynamic field). Caller must have asserted R is registered.
fun escrow_mut<T, R>(ledger: &mut RightsLedger<T>): &mut Balance<R> {
    df::borrow_mut<EscrowKey<R>, Balance<R>>(&mut ledger.id, EscrowKey<R> {})
}

// === Views ===

/// §6 Address ledger balance (data source for dividend record-date snapshots, compliance reports, and holder-registry exports).
public fun balance_of<T>(ledger: &RightsLedger<T>, addr: address): u64 {
    if (ledger.balances.contains(addr)) {
        *ledger.balances.borrow(addr)
    } else {
        0
    }
}

/// §6 Ledger total supply (total rights-form amount; dividend denominator).
public fun total_supply<T>(ledger: &RightsLedger<T>): u64 {
    ledger.total_supply
}

/// §6 Cumulative retired (nullified) amount.
public fun retired<T>(ledger: &RightsLedger<T>): u64 {
    ledger.retired
}

/// §8.1 Whether dividend asset type R is registered (used by dividend::distribute on first use).
public fun is_dividend_asset_registered<T, R>(ledger: &RightsLedger<T>): bool {
    ledger.acc_per_share.contains(type_name::with_defining_ids<R>())
}

/// §8.1 Current global index (per R). Aborts if not registered.
public fun acc_per_share<T, R>(ledger: &RightsLedger<T>): u128 {
    let asset = type_name::with_defining_ids<R>();
    assert!(ledger.acc_per_share.contains(asset), EDividendAssetNotRegistered);
    *ledger.acc_per_share.borrow(asset)
}

/// §8.2 Current claimable amount for address = settled pending + unsettled accrual
/// (computed at the current index, read-only).
public fun claimable_of<T, R>(ledger: &RightsLedger<T>, addr: address): u64 {
    let asset = type_name::with_defining_ids<R>();
    assert!(ledger.acc_per_share.contains(asset), EDividendAssetNotRegistered);
    let acc = *ledger.acc_per_share.borrow(asset);
    let bal = balance_of(ledger, addr);
    let (pending, checkpoint) = if (ledger.accounts.contains(addr)) {
        let accounts = ledger.accounts.borrow(addr);
        if (accounts.contains(&asset)) {
            let account = accounts.get(&asset);
            (account.pending, account.acc_checkpoint)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    let accrued = ((bal as u256) * ((acc - checkpoint) as u256) / (SCALE as u256)) as u64;
    pending + accrued
}

/// §8.1 Current escrow balance (for §8.3 conservation invariant tests:
/// escrow ≥ Σ pending + Σ unsettled accruals).
public fun escrow_value<T, R>(ledger: &RightsLedger<T>): u64 {
    let asset = type_name::with_defining_ids<R>();
    assert!(ledger.acc_per_share.contains(asset), EDividendAssetNotRegistered);
    df::borrow<EscrowKey<R>, Balance<R>>(&ledger.id, EscrowKey<R> {}).value()
}

/// §8.1 Index precision factor.
public fun scale(): u128 {
    SCALE
}

// === Test scaffolding (direct construction path when cross-module stubs are not yet available) ===

#[test_only]
public fun new_for_testing<T>(ctx: &mut TxContext): RightsLedger<T> {
    new<T>(ctx)
}

#[test_only]
public fun destroy_for_testing<T>(ledger: RightsLedger<T>) {
    let RightsLedger {
        id,
        balances,
        total_supply: _,
        retired: _,
        dividend_assets: _,
        dividend_whitelist: _,
        acc_per_share,
        accounts,
    } = ledger;
    balances.drop();
    acc_per_share.drop();
    accounts.drop();
    // note: escrow dynamic fields (Balance<R>) become unreachable when the UID is deleted; for testing only
    id.delete();
}
