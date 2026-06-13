/// §9.2 Cetus DLMM adapter — ADR-016 unified interface.
///
/// ⚠️ Validation scope (ADR-015 / §12 #12): the **logical correctness of this
/// module depends on the on-chain published DLMM implementation** (mainnet
/// package 0x0489a4…). The local dependency cetus-dlmm-interface is a
/// pure-interface package — all protocol function bodies `abort 1`, and no
/// test_only fixtures are provided (Pool / GlobalConfig / Versioned / Position
/// cannot be constructed locally) — therefore locally only **compile-level
/// verification** + **interception-layer unit tests before any DLMM call**
/// (driven through the flows production functions plus the #[test_only] exits
/// at the end of this file) are possible; forward paths (open position /
/// add-remove liquidity / collect fee / collect reward / the actual effects
/// and reconciliation of swaps) can only be verified via testnet integration
/// tests (see docs/testnet-plan.md).
///
/// One generic entry per operation (the ADR-007 `_tc`/`_ct`/`_tt` shell
/// enumeration is abolished, ADR-016): which legs are regulated is decided at
/// runtime by the global RegulatedAssetRegistry and enforced through the
/// `flows` hot-potato layer in PTB collaboration:
/// - eligibility: every operation requires one LegProof per pool leg
///   (`flows::prove_regulated_leg` = requirement + freeze table,
///   `flows::prove_open_leg` = not-registered assertion) and opens with
///   `flows::assert_legs<A, B>` — proofs are matched against the generic type
///   arguments, not the caller's declaration, so omitting or faking the other
///   side's check hard-aborts (8403/8404; the structural H-A1 fix);
/// - funds in: `open_position` / `add_liquidity` / `swap_*` consume `Inflow`
///   envelopes — a regulated leg is constructed by `inflow_from_token` (full
///   verify_to_coin gate: witness authorization + KYC + freeze + lockup +
///   gross ledger debit), an open leg by `flows::inflow_from_coin`
///   (not-registered assertion). Q4: the envelope is bound to the constructing
///   adapter witness (8406 on mismatch);
/// - funds out: every produced amount (change, removed liquidity, fees,
///   rewards, swap output) is returned as an `Outflow` envelope which the
///   same PTB must unload via `flows::outflow_to_token` (full
///   verify_from_coin gate + token.keep to sender) or `flows::outflow_to_coin`
///   (not-registered assertion + transfer to sender) — a registered asset can
///   never leave the adapter as a bare Coin. Q6: the reward coin R's form is
///   decided by the unloader per the registry verdict (regulated reward coins
///   are in scope).
///
/// Core functions (open_position_core / add_liquidity_core /
/// remove_liquidity_core / collect_fee_core / collect_reward_core /
/// swap_a2b_core / swap_b2a_core) are pure Coin/Balance operations shared by
/// the unified entries (cert / receipt hot-potato protocol interaction
/// unchanged).
///
/// Structural differences from the CLMM adapter (due to protocol model):
/// - every function carries an extra `versioned: &Versioned` protocol object;
/// - DLMM opens a position with immediate liquidity injection: `open_position`
///   consumes both legs' Inflow envelopes plus a bins/amounts multi-bin
///   injection plan and returns `(Outflow<A>, Outflow<B>, ID)` (change A,
///   change B, Staker ID);
/// - add-liquidity follows a bins + amounts plan (add_liquidity →
///   AddLiquidityCert → repay_add_liquidity), with no CLMM-style
///   delta_liquidity scalar;
/// - remove-liquidity removes per-bin according to bins + liquidity_shares;
///   the DLMM protocol has no slippage-bounded remove variant (CLMM's
///   remove_liquidity_with_slippage), so the unified entry asserts the
///   caller-supplied `min_amount_a`/`min_amount_b` floors on the realized
///   outputs itself (EInsufficientOutput — the same guard as the swaps;
///   keeps the unified remove signature isomorphic with CLMM);
/// - flash_swap has no sqrt_price_limit parameter (bin prices are discrete);
///   slippage is bounded solely by the explicit `min_amount_out` floor that
///   both swap cores assert on the realized output (ADP-H2).
///
/// General invariants:
/// - INV-7 (wording revised by ADR-016 §7.4): no signature returns Coin/Token;
///   produced funds leave only as the ability-less Outflow envelope whose only
///   two unloaders deliver to ctx.sender(). A restricted Coin exists only
///   transiently inside the envelope/adapter stack (existence domain ①) or
///   inside the pool (domain ②);
/// - INV-16: all produced owned objects land only on `ctx.sender()` with no
///   recipient parameter (Staker via stakers::wrap_dlmm_position; Token/Coin
///   via the flows unloaders);
/// - INV-13: every operation re-verifies per-leg caller eligibility every tx
///   via the mandatory LegProofs (KYC chain 3000-range + freeze 8405,
///   drop-only proofs cannot be held across transactions); funds-path
///   eligibility lives in the to_coin/from_coin gates executed by the
///   envelope constructors/unloaders. A frozen user's outbound unload aborts
///   and the whole tx rolls back — position frozen in place, same semantics
///   as the old shells.
///
/// The lock table (§7.4) is enforced via rules::verify_to_coin inside the
/// envelope constructor: a locked Token cannot pass the to_coin gate (5004);
/// the adapter does not re-implement this check.
///
/// Q8 premise (ADR-016 §5.2): every operation event takes identity_id via
/// kyc::identity_of — the sender must hold a KYC entry, even on all-open pools
/// (no entry aborts 3002, fail-closed).
module lockstream_adapters::dlmm_adapter;

use std::type_name::{Self, TypeName};
use cetusdlmm::config::GlobalConfig;
use cetusdlmm::pool::{Self as dlmm_pool, Pool};
use cetusdlmm::versioned::Versioned;
use sui::balance::{Self, Balance};
use sui::clock::Clock;
use sui::coin::{Self, Coin};
use sui::event;
use sui::token::{Token, TokenPolicy};
use lockstream::compliance_registry::ComplianceRegistry;
use lockstream::kyc::{Self, KycRegistry};
use lockstream::regulated_registry::RegulatedAssetRegistry;
use lockstream::rights_ledger::RightsLedger;
use lockstream_adapters::flows::{Self, Inflow, LegProof, Outflow};
use lockstream_adapters::stakers::{Self, DlmmPositionStaker};

// === Error codes (8300–8399; this package's 8000-range is partitioned per module) ===
// Eligibility failures (entry not found / revoked / expired / jurisdiction /
// tier) abort via kyc::assert_eligible (3000 range, INV-14 fail-closed) inside
// flows::prove_regulated_leg; to_coin authorization / lock table / registry
// insufficient balance abort via lockstream::rules (5000 range) inside the
// envelope constructor; per-leg proof/envelope violations abort via
// lockstream_adapters::flows (8400–8406). The old 8300 ESenderFrozen is
// absorbed by flows 8405 EProverFrozen, and the old 8304 ERegulatedAsset
// (send_or_destroy) by flows 8402 EOutflowAssetRegulated (ADR-016 §7.5).

/// The Position held by the Staker does not belong to the supplied pool
/// (fail-closed pre-check)
const EPoolMismatch: u64 = 8301;
/// Supplied funds are insufficient to cover the amount owed to the protocol
/// (open-position / add-liquidity repay / swap repay)
const EInsufficientInput: u64 = 8302;
/// Realized output is below the caller-specified minimum (slippage guard,
/// ADP-H2): the swap output against `min_amount_out`, or either remove-
/// liquidity leg against `min_amount_a`/`min_amount_b` (the DLMM protocol has
/// no slippage-bounded remove variant, so this module asserts the floors)
const EInsufficientOutput: u64 = 8303;

// === Adapter witness (Guardian registers cross-package via
// authorize_adapter<T, DlmmAdapter> keyed by TypeName
// (with_defining_ids resolution)) ===

/// No public constructor: only this module itself can instantiate it
/// (rules::verify_to_coin consumes the value; flows::consume_inflow asserts
/// the Inflow was built by this witness, Q4).
public struct DlmmAdapter has drop {}

// === Events (§8.4 tax/compliance reporting material: identity_id + gross amount + timestamp) ===

/// Open position: Position wrapped into DlmmPositionStaker and sent to sender.
/// amount_a/amount_b = actual gross amount deposited into the pool at open
/// (change is not counted).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct DlmmPositionOpened<phantom A, phantom B> has copy, drop {
    staker: ID,
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    amount_a: u64,
    amount_b: u64,
    timestamp_ms: u64,
}

/// Add liquidity (amount_a/amount_b = actual gross amount deposited into the pool; change not counted).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct DlmmLiquidityAdded<phantom A, phantom B> has copy, drop {
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    amount_a: u64,
    amount_b: u64,
    timestamp_ms: u64,
}

/// Remove liquidity (amount_a/amount_b = actual gross amount withdrawn from the pool).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct DlmmLiquidityRemoved<phantom A, phantom B> has copy, drop {
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    amount_a: u64,
    amount_b: u64,
    timestamp_ms: u64,
}

/// Collect fee (gross amount).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct DlmmFeeCollected<phantom A, phantom B> has copy, drop {
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    amount_a: u64,
    amount_b: u64,
    timestamp_ms: u64,
}

/// Collect mining reward (gross amount; reward = TypeName of the reward coin).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin;
/// the reward coin R is not a pool-leg filter dimension, so it stays as the
/// `reward: TypeName` attribute rather than a generic parameter.
public struct DlmmRewardCollected<phantom A, phantom B> has copy, drop {
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    reward: TypeName,
    amount: u64,
    timestamp_ms: u64,
}

/// Swap (amount_in = actual gross amount deposited into the pool (including protocol fee),
/// amount_out = actual gross amount withdrawn from the pool)
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct DlmmSwapped<phantom A, phantom B> has copy, drop {
    pool: ID,
    addr: address,
    identity_id: vector<u8>,
    a2b: bool,
    amount_in: u64,
    amount_out: u64,
    timestamp_ms: u64,
}

// === Regulated-leg deposit envelope shell (ADR-016 §5.2 / sketch §B.0) ===

/// Regulated-leg deposit: drives flows::inflow_from_token with the DlmmAdapter
/// witness (full verify_to_coin gate: witness authorization 5005 → KYC 3000 →
/// freeze 5000 → lockup 5004 → gross ledger debit → TokenUnwrapped event).
/// ≡ the old unwrap_token; the Guardian authorization granularity
/// (authorize_adapter<T, DlmmAdapter>) and TokenUnwrapped.adapter event
/// attribution are unchanged (ADR-016 §7.1).
public fun inflow_from_token<T>(
    token: Token<T>,
    policy: &TokenPolicy<T>,
    registry: &ComplianceRegistry<T>,
    regulated: &RegulatedAssetRegistry,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    clock: &Clock,
    ctx: &mut TxContext,
): Inflow<T> {
    flows::inflow_from_token(DlmmAdapter {}, token, policy, registry, regulated, ledger, kyc, clock, ctx)
}

// === Open position (cert hot-potato core; DLMM opens with immediate
// injection per a bins/amounts multi-bin plan, so unlike CLMM the unified
// entry consumes one Inflow per leg and returns both legs' change as Outflow
// envelopes; Position wrapped into DlmmPositionStaker lands only at sender,
// INV-16) ===

/// Open a position (unified; replaces open_position_tc/_ct/_tt). Requires one
/// LegProof per pool leg, matched against <A, B> and the tx sender
/// (8403/8404 — the H-A1 fix: there is no single-sided entry; a user frozen on
/// either leg cannot construct that leg's proof at all, prove_regulated_leg →
/// 8405 / prove_open_leg → 8400), and consumes one Inflow per leg (Q4: both
/// must be constructed under the DlmmAdapter witness, 8406 on mismatch).
/// Returns (change A, change B, Staker ID); the change envelopes must be
/// unloaded by the same PTB via flows::outflow_to_token / outflow_to_coin,
/// where the outbound compliance check runs.
public fun open_position<A, B>(
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    funds_a: Inflow<A>,
    funds_b: Inflow<B>,
    bins: vector<u32>,
    amounts_a: vector<u64>,
    amounts_b: vector<u64>,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>, ID) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (bal_a, _) = flows::consume_inflow(DlmmAdapter {}, funds_a);
    let (bal_b, _) = flows::consume_inflow(DlmmAdapter {}, funds_b);
    let (rest_a, rest_b, staker_id) = open_position_core(
        config,
        versioned,
        pool,
        kyc,
        coin::from_balance(bal_a, ctx),
        coin::from_balance(bal_b, ctx),
        bins,
        amounts_a,
        amounts_b,
        clock,
        ctx,
    );
    (
        flows::new_outflow(rest_a.into_balance()),
        flows::new_outflow(rest_b.into_balance()),
        staker_id,
    )
}

// === Add liquidity (Inflow per leg in; change per leg out as Outflow, INV-7) ===

/// Add liquidity (unified; replaces add_liquidity_tc/_ct/_tt): consumes one
/// Inflow per leg (Q4: both must be constructed under the DlmmAdapter witness,
/// 8406 on mismatch), injects according to the bins/amounts multi-bin plan,
/// and returns both legs' change as Outflow envelopes (hot potato: the same
/// PTB must unload each via flows::outflow_to_token / outflow_to_coin, where
/// the outbound compliance check runs).
public fun add_liquidity<A, B>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    funds_a: Inflow<A>,
    funds_b: Inflow<B>,
    bins: vector<u32>,
    amounts_a: vector<u64>,
    amounts_b: vector<u64>,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (bal_a, _) = flows::consume_inflow(DlmmAdapter {}, funds_a);
    let (bal_b, _) = flows::consume_inflow(DlmmAdapter {}, funds_b);
    let (rest_a, rest_b, amount_a, amount_b) = add_liquidity_core(
        staker,
        config,
        versioned,
        pool,
        coin::from_balance(bal_a, ctx),
        coin::from_balance(bal_b, ctx),
        bins,
        amounts_a,
        amounts_b,
        clock,
        ctx,
    );
    emit_liquidity_added(pool, staker, kyc, amount_a, amount_b, clock, ctx);
    (flows::new_outflow(rest_a.into_balance()), flows::new_outflow(rest_b.into_balance()))
}

// === Remove liquidity (both legs' output returned as Outflow, INV-7) ===

/// Remove liquidity (unified; replaces remove_liquidity_tc/_ct/_tt): removes
/// per-bin according to bins + liquidity_shares. min_amount_a/min_amount_b
/// are the slippage lower bounds on the realized outputs — the DLMM protocol
/// remove_liquidity has no slippage variant (unlike CLMM's
/// remove_liquidity_with_slippage), so this entry asserts the floors itself
/// after the core returns (EInsufficientOutput; keeps the unified remove
/// signature isomorphic with CLMM). Returns both legs' output as Outflow
/// envelopes.
public fun remove_liquidity<A, B>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    bins: vector<u32>,
    liquidity_shares: vector<u128>,
    min_amount_a: u64,
    min_amount_b: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (coin_a, coin_b) = remove_liquidity_core(
        staker, config, versioned, pool, bins, liquidity_shares, clock, ctx,
    );
    let (amount_a, amount_b) = (coin_a.value(), coin_b.value());
    // Slippage floors on the realized per-leg outputs (same guard as the swaps)
    assert_min_amount_out(amount_a, min_amount_a);
    assert_min_amount_out(amount_b, min_amount_b);
    emit_liquidity_removed(pool, staker, kyc, amount_a, amount_b, clock, ctx);
    (flows::new_outflow(coin_a.into_balance()), flows::new_outflow(coin_b.into_balance()))
}

// === Collect fee (both legs' accrued fees returned as Outflow) ===

/// Collect accrued fees (unified; replaces collect_fee_tc/_ct/_tt). Returns
/// both legs' fees as Outflow envelopes (zero-value envelopes are destroyed
/// by the unloaders without ledger writes or event noise).
public fun collect_fee<A, B>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (coin_a, coin_b) = collect_fee_core(staker, config, versioned, pool, ctx);
    let (amount_a, amount_b) = (coin_a.value(), coin_b.value());
    emit_fee_collected(pool, staker, kyc, amount_a, amount_b, clock, ctx);
    (flows::new_outflow(coin_a.into_balance()), flows::new_outflow(coin_b.into_balance()))
}

// === Collect mining reward (Q6: the reward coin R's form is decided by the
// unloader — outflow_to_token for a registered regulated reward,
// outflow_to_coin for an open one) ===

/// Collect the mining reward R (unified; replaces collect_reward_tc/_ct/_tt).
/// Returns the reward as an Outflow<R> envelope; whether R is regulated is
/// decided at unload by the registry verdict (Q6, ADR-016 §10 — the old
/// "reward coin must be an open asset" gate is gone from this module).
public fun collect_reward<A, B, R>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    clock: &Clock,
    ctx: &mut TxContext,
): Outflow<R> {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let balance_reward = collect_reward_core<A, B, R>(staker, config, versioned, pool, ctx);
    event::emit(DlmmRewardCollected<A, B> {
        pool: object::id(pool),
        position: stakers::dlmm_position_id(staker),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        reward: type_name::with_defining_ids<R>(),
        amount: balance_reward.value(),
        timestamp_ms: clock.timestamp_ms(),
    });
    flows::new_outflow(balance_reward)
}

// === Swap (flash_swap + repay core; exact-in/out distinguished by
// by_amount_in; amount is the in/out target quantity. Q5: the a2b/b2a
// direction pair is kept — "which side is restricted" is no longer part of
// the function name; the input remainder (exact-out change) and the output
// are both returned as Outflow envelopes. DLMM has no sqrt_price_limit (bin
// prices are discrete); every entry takes a `min_amount_out` slippage guard
// (ADP-H2): the realized output must be at least `min_amount_out` or the
// swap aborts with EInsufficientOutput) ===

/// Swap A → B (unified; replaces swap_t2c_tc / swap_c2t_ct / swap_a2b_tt):
/// consumes Inflow<A> (Q4 witness binding, 8406) → flash_swap/repay core →
/// returns (input remainder A, output B) as Outflow envelopes (hot potato:
/// the same PTB must unload both, where the outbound compliance check runs).
public fun swap_a2b<A, B>(
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    funds_in: Inflow<A>,
    by_amount_in: bool,
    amount: u64,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (balance_in, _) = flows::consume_inflow(DlmmAdapter {}, funds_in);
    let (rest_in, coin_out, amount_in, amount_out) = swap_a2b_core(
        config,
        versioned,
        pool,
        coin::from_balance(balance_in, ctx),
        by_amount_in,
        amount,
        min_amount_out,
        clock,
        ctx,
    );
    emit_swapped(pool, kyc, true, amount_in, amount_out, clock, ctx);
    (flows::new_outflow(rest_in.into_balance()), flows::new_outflow(coin_out.into_balance()))
}

/// Swap B → A (unified; replaces swap_c2t_tc / swap_t2c_ct / swap_b2a_tt),
/// mirror of swap_a2b. Returns (input remainder B, output A).
public fun swap_b2a<A, B>(
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    funds_in: Inflow<B>,
    by_amount_in: bool,
    amount: u64,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<B>, Outflow<A>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (balance_in, _) = flows::consume_inflow(DlmmAdapter {}, funds_in);
    let (rest_in, coin_out, amount_in, amount_out) = swap_b2a_core(
        config,
        versioned,
        pool,
        coin::from_balance(balance_in, ctx),
        by_amount_in,
        amount,
        min_amount_out,
        clock,
        ctx,
    );
    emit_swapped(pool, kyc, false, amount_in, amount_out, clock, ctx);
    (flows::new_outflow(rest_in.into_balance()), flows::new_outflow(coin_out.into_balance()))
}

// === Pure-Coin core (§9.2: shell/core layering; shared by the unified entries) ===

/// Open-position core (cert/hot-potato pattern): pool::open_position obtains
/// Position + OpenPositionCert → split Balance from input according to the
/// amount owed per open_cert_amounts → repay_open_position destroys cert →
/// Position wrapped into DlmmPositionStaker and lands only at sender
/// (INV-16; stakers::wrap_dlmm_position has no recipient parameter).
/// Returns (remaining A, remaining B, Staker ID).
fun open_position_core<A, B>(
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    mut coin_a: Coin<A>,
    mut coin_b: Coin<B>,
    bins: vector<u32>,
    amounts_a: vector<u64>,
    amounts_b: vector<u64>,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>, ID) {
    let (mut position, cert) = dlmm_pool::open_position(
        pool, bins, amounts_a, amounts_b, config, versioned, clock, ctx,
    );
    let (amount_a, amount_b) = dlmm_pool::open_cert_amounts(&cert);
    assert!(coin_a.value() >= amount_a && coin_b.value() >= amount_b, EInsufficientInput);
    dlmm_pool::repay_open_position(
        pool,
        &mut position,
        cert,
        coin_a.split(amount_a, ctx).into_balance(),
        coin_b.split(amount_b, ctx).into_balance(),
        versioned,
    );
    let position_id = object::id(&position);
    let pool_id = object::id(pool);
    let staker_id = stakers::wrap_dlmm_position(position, pool_id, ctx);
    event::emit(DlmmPositionOpened<A, B> {
        staker: staker_id,
        pool: pool_id,
        position: position_id,
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        amount_a,
        amount_b,
        timestamp_ms: clock.timestamp_ms(),
    });
    (coin_a, coin_b, staker_id)
}

/// Add-liquidity core (cert/hot-potato pattern): add_liquidity obtains
/// AddLiquidityCert → split Balance from input according to the amount owed
/// per amounts → repay_add_liquidity destroys cert. Returns
/// (remaining A, remaining B, gross amount A deposited, gross amount B deposited).
fun add_liquidity_core<A, B>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    mut coin_a: Coin<A>,
    mut coin_b: Coin<B>,
    bins: vector<u32>,
    amounts_a: vector<u64>,
    amounts_b: vector<u64>,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>, u64, u64) {
    assert!(stakers::dlmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    let position = stakers::borrow_dlmm_position_mut(staker);
    let cert = dlmm_pool::add_liquidity(
        pool, position, bins, amounts_a, amounts_b, config, versioned, clock, ctx,
    );
    let (amount_a, amount_b) = dlmm_pool::amounts(&cert);
    assert!(coin_a.value() >= amount_a && coin_b.value() >= amount_b, EInsufficientInput);
    dlmm_pool::repay_add_liquidity(
        pool,
        position,
        cert,
        coin_a.split(amount_a, ctx).into_balance(),
        coin_b.split(amount_b, ctx).into_balance(),
        versioned,
    );
    (coin_a, coin_b, amount_a, amount_b)
}

/// Remove-liquidity core: remove_liquidity removes per-bin according to
/// bins + liquidity_shares.
fun remove_liquidity_core<A, B>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    bins: vector<u32>,
    liquidity_shares: vector<u128>,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>) {
    assert!(stakers::dlmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    let (balance_a, balance_b) = dlmm_pool::remove_liquidity(
        pool,
        stakers::borrow_dlmm_position_mut(staker),
        bins,
        liquidity_shares,
        config,
        versioned,
        clock,
        ctx,
    );
    (coin::from_balance(balance_a, ctx), coin::from_balance(balance_b, ctx))
}

/// Collect-fee core: collect_position_fee withdraws all accrued fees.
fun collect_fee_core<A, B>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>) {
    assert!(stakers::dlmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    let (balance_a, balance_b) = dlmm_pool::collect_position_fee(
        pool,
        stakers::borrow_dlmm_position_mut(staker),
        config,
        versioned,
        ctx,
    );
    (coin::from_balance(balance_a, ctx), coin::from_balance(balance_b, ctx))
}

/// Collect-reward core: returns the reward Balance<R> for the unified entry
/// to envelope (the old core's send_or_destroy delivery moved to the flows
/// unloaders — Q6: R's form is decided there, so the old "reward coin must be
/// an open asset" gate is gone from this module; the event is emitted by the
/// unified entry).
fun collect_reward_core<A, B, R>(
    staker: &mut DlmmPositionStaker,
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    ctx: &TxContext,
): Balance<R> {
    assert!(stakers::dlmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    dlmm_pool::collect_position_reward<A, B, R>(
        pool,
        stakers::borrow_dlmm_position_mut(staker),
        config,
        versioned,
        ctx,
    )
}

/// Swap core (A → B): flash_swap obtains B-side output and receipt → split
/// the owed Balance from input according to pay_amount → repay_flash_swap
/// destroys receipt. Returns (remaining input A, output B, gross amount in,
/// gross amount out). `min_amount_out` is the slippage floor on the realized
/// B-side output (ADP-H2): for exact-in (by_amount_in == true) this bounds the
/// minimum received output; for exact-out (by_amount_in == false) the realized
/// output equals the requested amount, so the guard is naturally satisfied when
/// the caller passes a consistent value — the signature stays uniform across
/// both modes.
fun swap_a2b_core<A, B>(
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    mut coin_in: Coin<A>,
    by_amount_in: bool,
    amount: u64,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>, u64, u64) {
    let (out_a, out_b, receipt) = dlmm_pool::flash_swap(
        pool, true, by_amount_in, amount, config, versioned, clock, ctx,
    );
    // In the a2b direction the A-side output is always zero (guaranteed by the pool implementation)
    out_a.destroy_zero();
    let pay_amount = dlmm_pool::pay_amount(&receipt);
    assert!(coin_in.value() >= pay_amount, EInsufficientInput);
    dlmm_pool::repay_flash_swap(
        pool,
        coin_in.split(pay_amount, ctx).into_balance(),
        balance::zero<B>(),
        receipt,
        versioned,
    );
    let amount_out = out_b.value();
    // Slippage guard (ADP-H2): realized output must meet the caller's floor
    assert_min_amount_out(amount_out, min_amount_out);
    (coin_in, coin::from_balance(out_b, ctx), pay_amount, amount_out)
}

/// Swap core (B → A), mirror image of swap_a2b_core. `min_amount_out` is the
/// slippage floor on the realized A-side output (ADP-H2): for exact-in
/// (by_amount_in == true) this bounds the minimum received output; for exact-out
/// (by_amount_in == false) the realized output equals the requested amount, so
/// the guard is naturally satisfied when the caller passes a consistent value —
/// the signature stays uniform across both modes.
fun swap_b2a_core<A, B>(
    config: &GlobalConfig,
    versioned: &Versioned,
    pool: &mut Pool<A, B>,
    mut coin_in: Coin<B>,
    by_amount_in: bool,
    amount: u64,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<B>, Coin<A>, u64, u64) {
    let (out_a, out_b, receipt) = dlmm_pool::flash_swap(
        pool, false, by_amount_in, amount, config, versioned, clock, ctx,
    );
    out_b.destroy_zero();
    let pay_amount = dlmm_pool::pay_amount(&receipt);
    assert!(coin_in.value() >= pay_amount, EInsufficientInput);
    dlmm_pool::repay_flash_swap(
        pool,
        balance::zero<A>(),
        coin_in.split(pay_amount, ctx).into_balance(),
        receipt,
        versioned,
    );
    let amount_out = out_a.value();
    // Slippage guard (ADP-H2): realized output must meet the caller's floor
    assert_min_amount_out(amount_out, min_amount_out);
    (coin_in, coin::from_balance(out_a, ctx), pay_amount, amount_out)
}

/// Slippage guard (ADP-H2): the realized output must be at least the
/// caller-specified minimum, else abort with EInsufficientOutput. Shared by
/// both swap cores and by remove_liquidity's per-leg floors (the DLMM protocol
/// remove has no slippage variant), so the bound is enforced identically
/// everywhere.
fun assert_min_amount_out(amount_out: u64, min_amount_out: u64) {
    assert!(amount_out >= min_amount_out, EInsufficientOutput);
}

// === Event core ===

fun emit_liquidity_added<A, B>(
    pool: &Pool<A, B>,
    staker: &DlmmPositionStaker,
    kyc: &KycRegistry,
    amount_a: u64,
    amount_b: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    event::emit(DlmmLiquidityAdded<A, B> {
        pool: object::id(pool),
        position: stakers::dlmm_position_id(staker),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        amount_a,
        amount_b,
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun emit_liquidity_removed<A, B>(
    pool: &Pool<A, B>,
    staker: &DlmmPositionStaker,
    kyc: &KycRegistry,
    amount_a: u64,
    amount_b: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    event::emit(DlmmLiquidityRemoved<A, B> {
        pool: object::id(pool),
        position: stakers::dlmm_position_id(staker),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        amount_a,
        amount_b,
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun emit_fee_collected<A, B>(
    pool: &Pool<A, B>,
    staker: &DlmmPositionStaker,
    kyc: &KycRegistry,
    amount_a: u64,
    amount_b: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    event::emit(DlmmFeeCollected<A, B> {
        pool: object::id(pool),
        position: stakers::dlmm_position_id(staker),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        amount_a,
        amount_b,
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun emit_swapped<A, B>(
    pool: &Pool<A, B>,
    kyc: &KycRegistry,
    a2b: bool,
    amount_in: u64,
    amount_out: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    event::emit(DlmmSwapped<A, B> {
        pool: object::id(pool),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        a2b,
        amount_in,
        amount_out,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Interception-layer test exits (test compilation only; not included in
// production bytecode) ===
//
// The DLMM interface package cannot construct Pool / GlobalConfig / Versioned
// / Position locally (ADR-015), so the 7 unified operation functions (all of
// which take &mut Pool and similar protocol objects) are unreachable in local
// unit tests. After ADR-016 the interception layer is mostly **production
// functions directly testable without a Pool** (flows::prove_regulated_leg /
// prove_open_leg / assert_legs / inflow_* / outflow_* and this module's
// inflow_from_token shell) — the old assert_caller_eligible_for_testing /
// unwrap_token_for_testing / rewrap_coin_for_testing /
// send_or_destroy_for_testing exits are deleted (sketch §E.4). Only two seams
// remain Pool-blocked and keep an exit:

/// The swap cores and remove_liquidity's per-leg floors run this exact
/// `assert!` after the realized output is known, but reaching it through the
/// real path requires a &mut Pool (non-constructible locally). This exit
/// exposes the guard itself so the ADP-H2 floor and its EInsufficientOutput
/// (8303) abort code can be exercised without a Pool.
#[test_only]
public fun assert_min_amount_out_for_testing(amount_out: u64, min_amount_out: u64) {
    assert_min_amount_out(amount_out, min_amount_out)
}

/// Inflow<DlmmAdapter-bound> is a hot potato whose only consumers are the
/// operation functions (Pool-blocked locally) and flows::consume_inflow under
/// the matching witness (only this module can instantiate DlmmAdapter). This
/// exit runs the exact consume call the operation functions open with, so the
/// positive to_coin → consume → outflow round trip (ledger reconciliation
/// under the real DlmmAdapter witness) can be exercised without a Pool.
/// Returns (balance, regulated) exactly like flows::consume_inflow.
#[test_only]
public fun consume_inflow_for_testing<T>(flow: Inflow<T>): (Balance<T>, bool) {
    flows::consume_inflow(DlmmAdapter {}, flow)
}
