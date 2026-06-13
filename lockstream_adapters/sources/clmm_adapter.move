/// §9.2 Cetus CLMM adapter — ADR-016 unified interface.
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
/// - funds in: `add_liquidity` / `swap_*` consume `Inflow` envelopes — a
///   regulated leg is constructed by `inflow_from_token` (full verify_to_coin
///   gate: witness authorization + KYC + freeze + lockup + gross ledger
///   debit), an open leg by `flows::inflow_from_coin` (not-registered
///   assertion). Q4: the envelope is bound to the constructing adapter
///   witness (8406 on mismatch);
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
/// the unified entries (receipt/hot-potato protocol interaction unchanged).
///
/// General invariants:
/// - INV-7 (wording revised by ADR-016 §7.4): no signature returns Coin/Token;
///   produced funds leave only as the ability-less Outflow envelope whose only
///   two unloaders deliver to ctx.sender(). A restricted Coin exists only
///   transiently inside the envelope/adapter stack (existence domain ①) or
///   inside the pool (domain ②);
/// - INV-16: all produced owned objects land only on `ctx.sender()` with no
///   recipient parameter (Staker via stakers::wrap_clmm_position; Token/Coin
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
module lockstream_adapters::clmm_adapter;

use std::type_name::{Self, TypeName};
use cetus_clmm::config::GlobalConfig;
use cetus_clmm::pool::{Self, Pool};
use cetus_clmm::rewarder::RewarderGlobalVault;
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
use lockstream_adapters::stakers::{Self, ClmmPositionStaker};

// === Error codes (8200–8299; this package uses the 8000 range, partitioned per module) ===
// Eligibility failures (entry not found / revoked / expired / jurisdiction /
// tier) abort via kyc::assert_eligible (3000 range, INV-14 fail-closed) inside
// flows::prove_regulated_leg; to_coin authorization / lock table / registry
// insufficient balance abort via lockstream::rules (5000 range) inside the
// envelope constructor; per-leg proof/envelope violations abort via
// lockstream_adapters::flows (8400–8406). The old 8200 ESenderFrozen is
// absorbed by flows 8405 EProverFrozen, and the old 8204 ERegulatedAsset
// (send_or_destroy) by flows 8402 EOutflowAssetRegulated (ADR-016 §7.5).

/// The Position held by the Staker does not belong to the supplied pool (fail-closed pre-check)
const EPoolMismatch: u64 = 8201;
/// Supplied funds are insufficient to cover the amount owed to the protocol (add-liquidity repay / swap repay)
const EInsufficientInput: u64 = 8202;
/// Swap output is below the caller-specified minimum (slippage guard, ADP-H2)
const EInsufficientOutput: u64 = 8203;

// === Adapter witness (Guardian registers cross-package via
// authorize_adapter<T, ClmmAdapter> keyed by TypeName
// (with_defining_ids convention)) ===

/// No public constructor: only this module itself can instantiate it
/// (rules::verify_to_coin consumes the value; flows::consume_inflow asserts
/// the Inflow was built by this witness, Q4).
public struct ClmmAdapter has drop {}

// === Events (§8.4 tax/compliance reporting material: identity_id + gross amounts + timestamp) ===

/// Open position: Position wrapped into ClmmPositionStaker delivered to sender.
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct ClmmPositionOpened<phantom A, phantom B> has copy, drop {
    staker: ID,
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    tick_lower: u32,
    tick_upper: u32,
    timestamp_ms: u64,
}

/// Add liquidity (amount_a/amount_b = actual gross amounts deposited into the pool; change is excluded).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct ClmmLiquidityAdded<phantom A, phantom B> has copy, drop {
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    delta_liquidity: u128,
    amount_a: u64,
    amount_b: u64,
    timestamp_ms: u64,
}

/// Remove liquidity (amount_a/amount_b = actual gross amounts withdrawn from the pool).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct ClmmLiquidityRemoved<phantom A, phantom B> has copy, drop {
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    delta_liquidity: u128,
    amount_a: u64,
    amount_b: u64,
    timestamp_ms: u64,
}

/// Collect fee (gross amounts).
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct ClmmFeeCollected<phantom A, phantom B> has copy, drop {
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
public struct ClmmRewardCollected<phantom A, phantom B> has copy, drop {
    pool: ID,
    position: ID,
    addr: address,
    identity_id: vector<u8>,
    reward: TypeName,
    amount: u64,
    timestamp_ms: u64,
}

/// swap (amount_in = actual gross amount deposited into the pool (including protocol fee); amount_out = actual gross amount withdrawn from the pool)
/// Generic over the pool's two legs <A, B> for off-chain filtering by pool/coin.
public struct ClmmSwapped<phantom A, phantom B> has copy, drop {
    pool: ID,
    addr: address,
    identity_id: vector<u8>,
    a2b: bool,
    amount_in: u64,
    amount_out: u64,
    timestamp_ms: u64,
}

// === Regulated-leg deposit envelope shell (ADR-016 §5.2 / sketch §B.0) ===

/// Regulated-leg deposit: drives flows::inflow_from_token with the ClmmAdapter
/// witness (full verify_to_coin gate: witness authorization 5005 → KYC 3000 →
/// freeze 5000 → lockup 5004 → gross ledger debit → TokenUnwrapped event).
/// ≡ the old unwrap_token; the Guardian authorization granularity
/// (authorize_adapter<T, ClmmAdapter>) and TokenUnwrapped.adapter event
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
    flows::inflow_from_token(ClmmAdapter {}, token, policy, registry, regulated, ledger, kyc, clock, ctx)
}

// === Open position (Position wrapped into ClmmPositionStaker, delivered only to sender, INV-16) ===

/// Open a position (unified; replaces open_position_tc/_ct/_tt). No funds
/// parameters; requires one LegProof per pool leg, matched against <A, B> and
/// the tx sender (8403/8404 — the H-A1 fix: there is no single-sided entry; a
/// user frozen on either leg cannot construct that leg's proof at all,
/// prove_regulated_leg → 8405 / prove_open_leg → 8400). Returns the Staker ID.
public fun open_position<A, B>(
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    tick_lower: u32,
    tick_upper: u32,
    clock: &Clock,
    ctx: &mut TxContext,
): ID {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    open_position_core(config, pool, kyc, tick_lower, tick_upper, clock, ctx)
}

// === Add liquidity (Inflow per leg in; change per leg out as Outflow, INV-7) ===

/// Add liquidity (unified; replaces add_liquidity_tc/_ct/_tt): consumes one
/// Inflow per leg (Q4: both must be constructed under the ClmmAdapter witness,
/// 8406 on mismatch), injects according to delta_liquidity, and returns both
/// legs' change as Outflow envelopes (hot potato: the same PTB must unload
/// each via flows::outflow_to_token / outflow_to_coin, where the outbound
/// compliance check runs).
public fun add_liquidity<A, B>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    funds_a: Inflow<A>,
    funds_b: Inflow<B>,
    delta_liquidity: u128,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (bal_a, _) = flows::consume_inflow(ClmmAdapter {}, funds_a);
    let (bal_b, _) = flows::consume_inflow(ClmmAdapter {}, funds_b);
    let (rest_a, rest_b, amount_a, amount_b) = add_liquidity_core(
        staker,
        config,
        pool,
        coin::from_balance(bal_a, ctx),
        coin::from_balance(bal_b, ctx),
        delta_liquidity,
        clock,
        ctx,
    );
    emit_liquidity_added(pool, staker, kyc, delta_liquidity, amount_a, amount_b, clock, ctx);
    (flows::new_outflow(rest_a.into_balance()), flows::new_outflow(rest_b.into_balance()))
}

// === Remove liquidity (both legs' output returned as Outflow, INV-7) ===

/// Remove liquidity (unified; replaces remove_liquidity_tc/_ct/_tt):
/// min_amount_a/min_amount_b are the slippage lower bounds enforced by the
/// protocol core. Returns both legs' output as Outflow envelopes.
public fun remove_liquidity<A, B>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    delta_liquidity: u128,
    min_amount_a: u64,
    min_amount_b: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (coin_a, coin_b) = remove_liquidity_core(
        staker, config, pool, delta_liquidity, min_amount_a, min_amount_b, clock, ctx,
    );
    let (amount_a, amount_b) = (coin_a.value(), coin_b.value());
    emit_liquidity_removed(pool, staker, kyc, delta_liquidity, amount_a, amount_b, clock, ctx);
    (flows::new_outflow(coin_a.into_balance()), flows::new_outflow(coin_b.into_balance()))
}

// === Collect fee (both legs' accrued fees returned as Outflow) ===

/// Collect accrued fees (unified; replaces collect_fee_tc/_ct/_tt). Returns
/// both legs' fees as Outflow envelopes (zero-value envelopes are destroyed
/// by the unloaders without ledger writes or event noise).
public fun collect_fee<A, B>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (coin_a, coin_b) = collect_fee_core(staker, config, pool, ctx);
    let (amount_a, amount_b) = (coin_a.value(), coin_b.value());
    emit_fee_collected(pool, staker, kyc, amount_a, amount_b, clock, ctx);
    (flows::new_outflow(coin_a.into_balance()), flows::new_outflow(coin_b.into_balance()))
}

// === Collect mining reward (Q6: the reward coin R's form is decided by the
// unloader — outflow_to_token for a registered regulated reward,
// outflow_to_coin for an open one) ===

/// Collect the mining reward R (unified; replaces collect_reward_tc/_ct/_tt).
/// Returns the reward as an Outflow<R> envelope; whether R is regulated is
/// decided at unload by the registry verdict (Q6, ADR-016 §10).
public fun collect_reward<A, B, R>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    vault: &mut RewarderGlobalVault,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    clock: &Clock,
    ctx: &mut TxContext,
): Outflow<R> {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let balance_reward = collect_reward_core<A, B, R>(staker, config, pool, vault, clock);
    event::emit(ClmmRewardCollected<A, B> {
        pool: object::id(pool),
        position: stakers::clmm_position_id(staker),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        reward: type_name::with_defining_ids<R>(),
        amount: balance_reward.value(),
        timestamp_ms: clock.timestamp_ms(),
    });
    flows::new_outflow(balance_reward)
}

// === swap (flash_swap + repay core; exact-in/out distinguished by
// by_amount_in; amount is the in/out target quantity. Q5: the a2b/b2a
// direction pair is kept — "which side is restricted" is no longer part of
// the function name; the input remainder (exact-out change) and the output
// are both returned as Outflow envelopes. Every entry takes a
// `min_amount_out` slippage guard (ADP-H2): the realized output must be at
// least `min_amount_out` or the swap aborts with EInsufficientOutput) ===

/// swap A → B (unified; replaces swap_t2c_tc / swap_c2t_ct / swap_a2b_tt):
/// consumes Inflow<A> (Q4 witness binding, 8406) → flash_swap/repay core →
/// returns (input remainder A, output B) as Outflow envelopes (hot potato:
/// the same PTB must unload both, where the outbound compliance check runs).
public fun swap_a2b<A, B>(
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    funds_in: Inflow<A>,
    by_amount_in: bool,
    amount: u64,
    sqrt_price_limit: u128,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<A>, Outflow<B>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (balance_in, _) = flows::consume_inflow(ClmmAdapter {}, funds_in);
    let (rest_in, coin_out, amount_in, amount_out) = swap_a2b_core(
        config,
        pool,
        coin::from_balance(balance_in, ctx),
        by_amount_in,
        amount,
        sqrt_price_limit,
        min_amount_out,
        clock,
        ctx,
    );
    emit_swapped(pool, kyc, true, amount_in, amount_out, clock, ctx);
    (flows::new_outflow(rest_in.into_balance()), flows::new_outflow(coin_out.into_balance()))
}

/// swap B → A (unified; replaces swap_c2t_tc / swap_t2c_ct / swap_b2a_tt),
/// mirror of swap_a2b. Returns (input remainder B, output A).
public fun swap_b2a<A, B>(
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    proof_a: LegProof,
    proof_b: LegProof,
    funds_in: Inflow<B>,
    by_amount_in: bool,
    amount: u64,
    sqrt_price_limit: u128,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Outflow<B>, Outflow<A>) {
    flows::assert_legs<A, B>(&proof_a, &proof_b, ctx);
    let (balance_in, _) = flows::consume_inflow(ClmmAdapter {}, funds_in);
    let (rest_in, coin_out, amount_in, amount_out) = swap_b2a_core(
        config,
        pool,
        coin::from_balance(balance_in, ctx),
        by_amount_in,
        amount,
        sqrt_price_limit,
        min_amount_out,
        clock,
        ctx,
    );
    emit_swapped(pool, kyc, false, amount_in, amount_out, clock, ctx);
    (flows::new_outflow(rest_in.into_balance()), flows::new_outflow(coin_out.into_balance()))
}

// === Pure Coin core (§9.2 shell + core layering; shared by the unified entries) ===

/// Open position core: pool::open_position → wrap into ClmmPositionStaker
/// delivered only to sender (INV-16; stakers::wrap_clmm_position accepts no
/// recipient parameter).
fun open_position_core<A, B>(
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    kyc: &KycRegistry,
    tick_lower: u32,
    tick_upper: u32,
    clock: &Clock,
    ctx: &mut TxContext,
): ID {
    let position = pool::open_position(config, pool, tick_lower, tick_upper, ctx);
    let position_id = object::id(&position);
    let pool_id = object::id(pool);
    let staker_id = stakers::wrap_clmm_position(position, pool_id, ctx);
    event::emit(ClmmPositionOpened<A, B> {
        staker: staker_id,
        pool: pool_id,
        position: position_id,
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        tick_lower,
        tick_upper,
        timestamp_ms: clock.timestamp_ms(),
    });
    staker_id
}

/// Add liquidity core (receipt/hot-potato pattern): add_liquidity obtains an
/// AddLiquidityReceipt → splits the required Balance from the supplied funds
/// according to the amount owed → repay_add_liquidity destroys the receipt.
/// Returns (remaining A, remaining B, gross amount A deposited, gross amount B deposited).
fun add_liquidity_core<A, B>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    mut coin_a: Coin<A>,
    mut coin_b: Coin<B>,
    delta_liquidity: u128,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>, u64, u64) {
    assert!(stakers::clmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    let receipt = pool::add_liquidity(
        config,
        pool,
        stakers::borrow_clmm_position_mut(staker),
        delta_liquidity,
        clock,
    );
    let (amount_a, amount_b) = pool::add_liquidity_pay_amount(&receipt);
    assert!(coin_a.value() >= amount_a && coin_b.value() >= amount_b, EInsufficientInput);
    pool::repay_add_liquidity(
        config,
        pool,
        coin_a.split(amount_a, ctx).into_balance(),
        coin_b.split(amount_b, ctx).into_balance(),
        receipt,
    );
    (coin_a, coin_b, amount_a, amount_b)
}

/// Remove liquidity core: removes liquidity then asserts each realized leg
/// against the caller-supplied slippage floor (ADP-H2/M-A2). Inlined from the
/// `pool::remove_liquidity` + two min-amount asserts that the upstream
/// `pool::remove_liquidity_with_slippage` wrapper performs, because that
/// wrapper is absent on the testnet `cetus_clmm` package. The two assertions
/// reuse this adapter's existing slippage error code `EInsufficientOutput`
/// (8203) — the same code used by the swap path here and mirroring the DLMM
/// adapter's remove-liquidity floor (8303) — so the error-code scheme and
/// abort semantics are unchanged.
fun remove_liquidity_core<A, B>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    delta_liquidity: u128,
    min_amount_a: u64,
    min_amount_b: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>) {
    assert!(stakers::clmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    let (balance_a, balance_b) = pool::remove_liquidity(
        config,
        pool,
        stakers::borrow_clmm_position_mut(staker),
        delta_liquidity,
        clock,
    );
    assert!(balance_a.value() >= min_amount_a, EInsufficientOutput);
    assert!(balance_b.value() >= min_amount_b, EInsufficientOutput);
    (coin::from_balance(balance_a, ctx), coin::from_balance(balance_b, ctx))
}

/// Collect fee core (recalculate = true: called in a standalone transaction; recalculation ensures the full accrued amount is collected).
fun collect_fee_core<A, B>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>) {
    assert!(stakers::clmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    let (balance_a, balance_b) = pool::collect_fee(
        config,
        pool,
        stakers::borrow_clmm_position_mut(staker),
        true,
    );
    (coin::from_balance(balance_a, ctx), coin::from_balance(balance_b, ctx))
}

/// Collect reward core: returns the reward Balance<R> for the unified entry
/// to envelope (the old core's send_or_destroy delivery moved to the flows
/// unloaders — Q6: R's form is decided there, so the old "reward coin must be
/// an open asset" gate is gone from this module).
fun collect_reward_core<A, B, R>(
    staker: &mut ClmmPositionStaker,
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    vault: &mut RewarderGlobalVault,
    clock: &Clock,
): Balance<R> {
    assert!(stakers::clmm_pool_id(staker) == object::id(pool), EPoolMismatch);
    pool::collect_reward<A, B, R>(
        config,
        pool,
        stakers::borrow_clmm_position_mut(staker),
        vault,
        true,
        clock,
    )
}

/// swap core (A → B): flash_swap extracts B-side output and a receipt →
/// splits the required Balance from the input according to swap_pay_amount
/// → repay_flash_swap destroys the receipt.
/// Returns (remaining input A, output B, gross amount in, gross amount out).
fun swap_a2b_core<A, B>(
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    mut coin_in: Coin<A>,
    by_amount_in: bool,
    amount: u64,
    sqrt_price_limit: u128,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<A>, Coin<B>, u64, u64) {
    let (out_a, out_b, receipt) = pool::flash_swap(
        config, pool, true, by_amount_in, amount, sqrt_price_limit, clock,
    );
    // In the a2b direction the A-side output is always zero (guaranteed by the pool implementation)
    out_a.destroy_zero();
    let pay_amount = pool::swap_pay_amount(&receipt);
    assert!(coin_in.value() >= pay_amount, EInsufficientInput);
    pool::repay_flash_swap(
        config,
        pool,
        coin_in.split(pay_amount, ctx).into_balance(),
        balance::zero<B>(),
        receipt,
    );
    let amount_out = out_b.value();
    // Slippage guard (ADP-H2): for exact-in (by_amount_in == true) this bounds
    // the minimum received output; for exact-out (by_amount_in == false)
    // amount_out equals the requested output, so a consistent caller value
    // satisfies the guard naturally — keeping the signature uniform.
    assert!(amount_out >= min_amount_out, EInsufficientOutput);
    (coin_in, coin::from_balance(out_b, ctx), pay_amount, amount_out)
}

/// swap core (B → A), mirror of swap_a2b_core.
fun swap_b2a_core<A, B>(
    config: &GlobalConfig,
    pool: &mut Pool<A, B>,
    mut coin_in: Coin<B>,
    by_amount_in: bool,
    amount: u64,
    sqrt_price_limit: u128,
    min_amount_out: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): (Coin<B>, Coin<A>, u64, u64) {
    let (out_a, out_b, receipt) = pool::flash_swap(
        config, pool, false, by_amount_in, amount, sqrt_price_limit, clock,
    );
    out_b.destroy_zero();
    let pay_amount = pool::swap_pay_amount(&receipt);
    assert!(coin_in.value() >= pay_amount, EInsufficientInput);
    pool::repay_flash_swap(
        config,
        pool,
        balance::zero<A>(),
        coin_in.split(pay_amount, ctx).into_balance(),
        receipt,
    );
    let amount_out = out_a.value();
    // Slippage guard (ADP-H2): for exact-in (by_amount_in == true) this bounds
    // the minimum received output; for exact-out (by_amount_in == false)
    // amount_out equals the requested output, so a consistent caller value
    // satisfies the guard naturally — keeping the signature uniform.
    assert!(amount_out >= min_amount_out, EInsufficientOutput);
    (coin_in, coin::from_balance(out_a, ctx), pay_amount, amount_out)
}

// === Event core ===

fun emit_liquidity_added<A, B>(
    pool: &Pool<A, B>,
    staker: &ClmmPositionStaker,
    kyc: &KycRegistry,
    delta_liquidity: u128,
    amount_a: u64,
    amount_b: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    event::emit(ClmmLiquidityAdded<A, B> {
        pool: object::id(pool),
        position: stakers::clmm_position_id(staker),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        delta_liquidity,
        amount_a,
        amount_b,
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun emit_liquidity_removed<A, B>(
    pool: &Pool<A, B>,
    staker: &ClmmPositionStaker,
    kyc: &KycRegistry,
    delta_liquidity: u128,
    amount_a: u64,
    amount_b: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    event::emit(ClmmLiquidityRemoved<A, B> {
        pool: object::id(pool),
        position: stakers::clmm_position_id(staker),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        delta_liquidity,
        amount_a,
        amount_b,
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun emit_fee_collected<A, B>(
    pool: &Pool<A, B>,
    staker: &ClmmPositionStaker,
    kyc: &KycRegistry,
    amount_a: u64,
    amount_b: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    event::emit(ClmmFeeCollected<A, B> {
        pool: object::id(pool),
        position: stakers::clmm_position_id(staker),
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
    event::emit(ClmmSwapped<A, B> {
        pool: object::id(pool),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        a2b,
        amount_in,
        amount_out,
        timestamp_ms: clock.timestamp_ms(),
    });
}
