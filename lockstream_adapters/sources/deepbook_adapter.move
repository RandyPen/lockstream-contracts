/// §9.2 DeepBook V3 adapter — ADR-016 unified interface.
///
/// One generic entry per operation (the ADR-007 `_tc`/`_ct`/`_tt` and
/// restricted/unrestricted shell enumeration is abolished, ADR-016): which legs
/// are regulated is decided at runtime by the global RegulatedAssetRegistry and
/// enforced through the `flows` hot-potato layer in PTB collaboration:
/// - eligibility: every order operation requires one LegProof per pool leg
///   (`flows::prove_regulated_leg` = requirement + freeze table,
///   `flows::prove_open_leg` = not-registered assertion) and opens with
///   `flows::assert_legs<B, Q>` — proofs are matched against the generic type
///   arguments, not the caller's declaration, so omitting or faking the other
///   side's check hard-aborts (8403/8404; the structural H-A1 fix);
/// - funds in: `deposit<C>` consumes an `Inflow<C>` envelope — a regulated leg
///   is constructed by `inflow_from_token` (full verify_to_coin gate: witness
///   authorization + KYC + freeze + lockup + gross ledger debit), an open leg
///   by `flows::inflow_from_coin` (not-registered assertion). Q4: the envelope
///   is bound to the constructing adapter witness (8406 on mismatch);
/// - funds out: `withdraw<C>` returns an `Outflow<C>` envelope which the same
///   PTB must unload via `flows::outflow_to_token` (full verify_from_coin gate
///   + token.keep to sender) or `flows::outflow_to_coin` (not-registered
///   assertion + transfer to sender) — a registered asset can never leave the
///   adapter as a bare Coin.
///
/// General invariants:
/// - INV-7 (wording revised by ADR-016 §7.4): no signature returns
///   Coin/Token; withdrawal returns the ability-less Outflow envelope whose
///   only two unloaders deliver to ctx.sender(). A restricted Coin exists only
///   inside the BM custody within the Staker (§3 existence domain ③) or
///   transiently inside the envelope/adapter stack (domain ①); order/cancel/
///   settle funds flow entirely within BM/pool custody, producing no Coin;
/// - INV-16: all produced owned objects land only on `ctx.sender()` with no
///   recipient parameter. The BM is created with owner = sender, then wrapped
///   without sharing: external code cannot obtain &mut BalanceManager, and
///   `generate_proof_as_owner` only succeeds for the owner (§9.1 structural
///   escape closure);
/// - INV-13: order operations re-verify per-leg caller eligibility every tx
///   via the mandatory LegProofs (KYC chain 3000-range + freeze 8405,
///   drop-only proofs cannot be held across transactions); funds-path
///   eligibility lives in the to_coin/from_coin gates executed by the
///   envelope constructors/unloaders (Q3: freeze semantics are asset-level —
///   `deposit<C>`/`withdraw<C>` check C itself only, an open C is ungated).
///
/// Q8 premise (ADR-016 §5.2): every operation event takes identity_id via
/// kyc::identity_of — the sender must hold a KYC entry, even on all-open pools
/// (no entry aborts 3002, fail-closed).
module lockstream_adapters::deepbook_adapter;

use std::type_name;
use deepbook::balance_manager;
use deepbook::pool::Pool;
use sui::clock::Clock;
use sui::coin;
use sui::event;
use sui::token::{Token, TokenPolicy};
use lockstream::compliance_registry::{Self, ComplianceRegistry};
use lockstream::kyc::{Self, KycRegistry};
use lockstream::regulated_registry::{Self, RegulatedAssetRegistry};
use lockstream::rights_ledger::RightsLedger;
use lockstream_adapters::flows::{Self, Inflow, LegProof, Outflow};
use lockstream_adapters::stakers::{Self, BalanceManagerStaker, StakerDirectory};

// === Error codes (8100–8199; this package's 8000-range is partitioned by module) ===
// Eligibility-check failures (entry missing / revoked / expired / jurisdiction /
// level) are raised by kyc::assert_eligible in the 3000 range; the witness-
// authorization / lock-table / freeze re-check on the to_coin/from_coin side is
// guarded by lockstream::rules in the 5000 range; per-leg proof/envelope
// violations are raised by lockstream_adapters::flows in the 8400 range
// (8400–8406). The old 8102 ERestrictedAssetMismatch / 8103
// ERegulatedCounterparty are structurally absorbed by flows 8401/8402
// (ADR-016 §7.5: there is no "unrestricted path" left to misuse).

/// Caller is in the freeze table. Retained solely for `new_balance_manager`'s
/// entry eligibility check (Q2: the <T>-bound BM creation check stays as-is);
/// the order/funds-path freeze checks live in flows (prove_regulated_leg 8405)
/// and rules (verify_to_coin / verify_from_coin, 5000).
const ECallerFrozen: u64 = 8100;
/// Deposit/withdraw amount is 0 (reject creating zero-value envelope/Coin noise).
const EZeroAmount: u64 = 8101;

// === Adapter witness (§3 to_coin allowlist member; the Guardian registers
// cross-package via compliance_registry::authorize_adapter<T, DeepBookAdapter>
// keyed by TypeName using the with_defining_ids convention) ===

/// No public constructor: only this module itself can instantiate it
/// (rules::verify_to_coin consumes the value; flows::consume_inflow asserts
/// the Inflow was built by this witness, Q4).
public struct DeepBookAdapter has drop {}

// === Events (§8.4 uniform reporting substrate: identity_id + gross amount + timestamp) ===

/// BM Staker created (owner = sender, INV-16).
public struct BalanceManagerCreated has copy, drop {
    staker_id: ID,
    balance_manager_id: ID,
    owner: address,
    identity_id: vector<u8>,
    timestamp_ms: u64,
}

/// Asset deposited into the BM inside the Staker (restricted = whether the
/// consumed Inflow was a regulated deposit; amount is the gross amount).
/// Generic over the deposited coin type <C> for off-chain filtering by asset;
/// the old `asset: TypeName` attribute is dropped (it is now the generic
/// parameter).
public struct ManagerDeposited<phantom C> has copy, drop {
    staker_id: ID,
    restricted: bool,
    addr: address,
    identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// Asset withdrawn from the BM inside the Staker (restricted = the
/// RegulatedAssetRegistry verdict for C; the actual outbound compliance gate
/// runs in the flows unloader that consumes the returned Outflow; amount is
/// the gross amount).
/// Generic over the withdrawn coin type <C> for off-chain filtering by asset;
/// the old `asset: TypeName` attribute is dropped (it is now the generic
/// parameter).
public struct ManagerWithdrawn<phantom C> has copy, drop {
    staker_id: ID,
    restricted: bool,
    addr: address,
    identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// Order placed (limit/market; quantity is the gross amount denominated in base; market order records price as 0).
/// Generic over the DeepBook pool's <Base, Quote> legs for off-chain filtering by pool/coin.
public struct OrderPlaced<phantom B, phantom Q> has copy, drop {
    staker_id: ID,
    pool_id: ID,
    order_id: u128,
    client_order_id: u64,
    is_bid: bool,
    is_market: bool,
    price: u64,
    quantity: u64,
    addr: address,
    identity_id: vector<u8>,
    timestamp_ms: u64,
}

/// Order canceled (funds returned to BM custody).
/// Generic over the DeepBook pool's <Base, Quote> legs for off-chain filtering by pool/coin.
public struct OrderCanceled<phantom B, phantom Q> has copy, drop {
    staker_id: ID,
    pool_id: ID,
    order_id: u128,
    addr: address,
    identity_id: vector<u8>,
    timestamp_ms: u64,
}

/// Settled amounts withdrawn (filled balance moved from pool → BM custody).
/// Emitted while operating the DeepBook Pool<B, Q>, so it is generic over the
/// pool's <Base, Quote> legs for off-chain filtering by pool/coin (this is a
/// pool-scoped settle, not a single-coin move).
public struct SettledWithdrawn<phantom B, phantom Q> has copy, drop {
    staker_id: ID,
    pool_id: ID,
    addr: address,
    identity_id: vector<u8>,
    timestamp_ms: u64,
}

// === Entry eligibility check (used only by new_balance_manager; Q2 unchanged) ===

/// BM-creation eligibility: the sender passes the asset-level Requirement
/// (queried from KycRegistry; failure aborts with a 3000-range error code,
/// fail-closed) and is not in the freeze table.
fun assert_caller_eligible<T>(
    registry: &ComplianceRegistry<T>,
    kyc: &KycRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    let sender = ctx.sender();
    let requirement = compliance_registry::requirement(registry);
    kyc::assert_eligible(kyc, sender, &requirement, clock);
    assert!(!compliance_registry::is_frozen(registry, sender), ECallerFrozen);
}

// === Create BM Staker (§9.1: new_with_custom_owner(sender), then wrap directly without sharing) ===

/// Create a BalanceManager and wrap it into a BalanceManagerStaker; the Staker
/// is transferred only to the caller (INV-16). Eligibility is checked against
/// registry.requirement + KycRegistry for the caller's address.
/// **One per address**: the StakerDirectory performs a duplicate check and
/// registration (registration key = sender, matching Staker ownership); a
/// second creation by the same address aborts (stakers 8001).
/// Q2 (ADR-016 §10): kept as-is with the <T> asset binding; revisiting the
/// binding is a separate decision.
/// Returns the Staker ID.
public fun new_balance_manager<T>(
    directory: &mut StakerDirectory,
    registry: &ComplianceRegistry<T>,
    kyc: &KycRegistry,
    clock: &Clock,
    ctx: &mut TxContext,
): ID {
    assert_caller_eligible(registry, kyc, clock, ctx);

    let sender = ctx.sender();
    // One per address: duplicate check before creation (fail-fast, stakers 8001).
    stakers::assert_no_balance_manager_staker(directory, sender);
    // owner = sender: generate_proof_as_owner is immediately usable when the
    // user signs (§9.1); wrap directly without sharing — after wrapping,
    // external code cannot obtain &mut BM, structurally closing the escape.
    let bm = balance_manager::new_with_custom_owner(sender, ctx);
    let balance_manager_id = object::id(&bm);
    let staker_id = stakers::wrap_balance_manager(bm, ctx);
    // Register <sender, Staker ID> after creation (duplicate registration also
    // aborts — defensive double-check).
    stakers::register_balance_manager_staker(directory, sender, staker_id);

    event::emit(BalanceManagerCreated {
        staker_id,
        balance_manager_id,
        owner: sender,
        identity_id: kyc::identity_of(kyc, sender),
        timestamp_ms: clock.timestamp_ms(),
    });
    staker_id
}

// === Regulated-leg deposit envelope shell (ADR-016 §5.2 / sketch §B.0) ===

/// Regulated-leg deposit: drives flows::inflow_from_token with the
/// DeepBookAdapter witness (full verify_to_coin gate: witness authorization
/// 5005 → KYC 3000 → freeze 5000 → lockup 5004 → gross ledger debit →
/// TokenUnwrapped event). ≡ the old deposit_restricted front half /
/// restricted_to_coin; the Guardian authorization granularity
/// (authorize_adapter<T, DeepBookAdapter>) and TokenUnwrapped.adapter event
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
    flows::inflow_from_token(DeepBookAdapter {}, token, policy, registry, regulated, ledger, kyc, clock, ctx)
}

// === Deposit / Withdraw (BM dimension, not tied to a pool; unified, replaces
// deposit_restricted/deposit_unrestricted + withdraw_restricted/withdraw_unrestricted) ===

/// Deposit asset C into the BM inside the Staker, consuming an Inflow<C>
/// envelope. F-2: no &RegulatedAssetRegistry parameter — the regulated verdict
/// was fixed at envelope construction (the constructors are the compliance
/// gates), and the ManagerDeposited.restricted field is taken from
/// consume_inflow. Q4: the envelope must have been constructed by this
/// adapter's witness (8406 on mismatch). Q3: freeze is asset-level — C's own
/// gate ran in the constructor; no cross-asset account freeze applies here.
public fun deposit<C>(
    staker: &mut BalanceManagerStaker,
    kyc: &KycRegistry,
    funds: Inflow<C>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let amount = flows::inflow_value(&funds);
    assert!(amount > 0, EZeroAmount);
    let (balance, restricted) = flows::consume_inflow(DeepBookAdapter {}, funds);
    stakers::borrow_balance_manager_mut(staker).deposit(coin::from_balance(balance, ctx), ctx);

    event::emit(ManagerDeposited<C> {
        staker_id: object::id(staker),
        restricted,
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// Withdraw asset C from the BM inside the Staker, returning an Outflow<C>
/// envelope (hot potato: the same PTB must unload it via
/// flows::outflow_to_token / outflow_to_coin, where the outbound compliance
/// check — KYC + freeze + ledger re-credit, or the not-registered assertion —
/// is executed; a frozen user's withdrawal aborts there and the whole tx rolls
/// back, position frozen in place, same semantics as the old shells).
/// The `regulated` parameter is used ONLY to fill ManagerWithdrawn.restricted
/// (ADR-016 §5.2): the compliance verdict itself is enforced by the unloader.
public fun withdraw<C>(
    staker: &mut BalanceManagerStaker,
    regulated: &RegulatedAssetRegistry,
    kyc: &KycRegistry,
    amount: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): Outflow<C> {
    assert!(amount > 0, EZeroAmount);
    // BM owner == sender (§9.1), so generate_proof_as_owner succeeds inside withdraw.
    let coin = stakers::borrow_balance_manager_mut(staker).withdraw<C>(amount, ctx);

    event::emit(ManagerWithdrawn<C> {
        staker_id: object::id(staker),
        restricted: regulated_registry::is_regulated(
            regulated,
            type_name::with_defining_ids<C>(),
        ),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });
    flows::new_outflow(coin.into_balance())
}

// === Orders (funds flow entirely within BM/pool custody; no Coin in or out;
// unified, replaces the *_tc/_ct/_tt triplets) ===

/// Place a limit order. No funds parameters (funds stay in BM/pool custody);
/// requires one LegProof per pool leg, matched against <B, Q> and the tx
/// sender (8403/8404 — the H-A1 fix: there is no single-sided entry; a user
/// frozen on either leg cannot construct that leg's proof at all,
/// prove_regulated_leg → 8405 / prove_open_leg → 8400). Returns order_id.
public fun place_limit_order<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    proof_base: LegProof,
    proof_quote: LegProof,
    client_order_id: u64,
    order_type: u8,
    self_matching_option: u8,
    price: u64,
    quantity: u64,
    is_bid: bool,
    pay_with_deep: bool,
    expire_timestamp: u64,
    clock: &Clock,
    ctx: &TxContext,
): u128 {
    flows::assert_legs<B, Q>(&proof_base, &proof_quote, ctx);
    place_limit_order_core(
        staker,
        pool,
        kyc,
        client_order_id,
        order_type,
        self_matching_option,
        price,
        quantity,
        is_bid,
        pay_with_deep,
        expire_timestamp,
        clock,
        ctx,
    )
}

/// Place a market order (per-leg proof enforcement as in place_limit_order).
/// Returns order_id.
public fun place_market_order<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    proof_base: LegProof,
    proof_quote: LegProof,
    client_order_id: u64,
    self_matching_option: u8,
    quantity: u64,
    is_bid: bool,
    pay_with_deep: bool,
    clock: &Clock,
    ctx: &TxContext,
): u128 {
    flows::assert_legs<B, Q>(&proof_base, &proof_quote, ctx);
    place_market_order_core(
        staker,
        pool,
        kyc,
        client_order_id,
        self_matching_option,
        quantity,
        is_bid,
        pay_with_deep,
        clock,
        ctx,
    )
}

/// Cancel an order (funds returned to BM custody, do not leave the Staker;
/// per-leg proof enforcement as in place_limit_order).
public fun cancel_order<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    proof_base: LegProof,
    proof_quote: LegProof,
    order_id: u128,
    clock: &Clock,
    ctx: &TxContext,
) {
    flows::assert_legs<B, Q>(&proof_base, &proof_quote, ctx);
    cancel_order_core(staker, pool, kyc, order_id, clock, ctx);
}

/// Withdraw settled amounts (filled balance moves pool → BM custody only; no
/// Coin is produced; per-leg proof enforcement as in place_limit_order).
public fun withdraw_settled<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    proof_base: LegProof,
    proof_quote: LegProof,
    clock: &Clock,
    ctx: &TxContext,
) {
    flows::assert_legs<B, Q>(&proof_base, &proof_quote, ctx);
    withdraw_settled_core(staker, pool, kyc, clock, ctx);
}

// === View functions ===

/// Available balance of asset C in the BM inside the Staker (open-order
/// reserves are not included).
public fun manager_balance<C>(staker: &BalanceManagerStaker): u64 {
    stakers::borrow_balance_manager(staker).balance<C>()
}

/// Object ID of the BM inside the Staker (for off-chain indexing / event
/// reconciliation).
public fun manager_id(staker: &BalanceManagerStaker): ID {
    stakers::borrow_balance_manager(staker).id()
}

// === Pure-Coin core (§9.2 shell + core: per-leg eligibility is enforced by
// the unified entries via assert_legs; the core only performs proof generation
// + pool interaction + event emission; funds never leave BM/pool custody) ===

fun place_limit_order_core<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    client_order_id: u64,
    order_type: u8,
    self_matching_option: u8,
    price: u64,
    quantity: u64,
    is_bid: bool,
    pay_with_deep: bool,
    expire_timestamp: u64,
    clock: &Clock,
    ctx: &TxContext,
): u128 {
    let staker_id = object::id(staker);
    let bm = stakers::borrow_balance_manager_mut(staker);
    // owner == sender (fixed at BM creation, §9.1); a non-owner cannot obtain
    // the Staker and therefore cannot pass this check.
    let proof = bm.generate_proof_as_owner(ctx);
    let order_info = pool.place_limit_order(
        bm,
        &proof,
        client_order_id,
        order_type,
        self_matching_option,
        price,
        quantity,
        is_bid,
        pay_with_deep,
        expire_timestamp,
        clock,
        ctx,
    );
    let order_id = order_info.order_id();

    event::emit(OrderPlaced<B, Q> {
        staker_id,
        pool_id: object::id(pool),
        order_id,
        client_order_id,
        is_bid,
        is_market: false,
        price,
        quantity,
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        timestamp_ms: clock.timestamp_ms(),
    });
    order_id
}

fun place_market_order_core<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    client_order_id: u64,
    self_matching_option: u8,
    quantity: u64,
    is_bid: bool,
    pay_with_deep: bool,
    clock: &Clock,
    ctx: &TxContext,
): u128 {
    let staker_id = object::id(staker);
    let bm = stakers::borrow_balance_manager_mut(staker);
    let proof = bm.generate_proof_as_owner(ctx);
    let order_info = pool.place_market_order(
        bm,
        &proof,
        client_order_id,
        self_matching_option,
        quantity,
        is_bid,
        pay_with_deep,
        clock,
        ctx,
    );
    let order_id = order_info.order_id();

    event::emit(OrderPlaced<B, Q> {
        staker_id,
        pool_id: object::id(pool),
        order_id,
        client_order_id,
        is_bid,
        is_market: true,
        price: 0,
        quantity,
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        timestamp_ms: clock.timestamp_ms(),
    });
    order_id
}

fun cancel_order_core<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    order_id: u128,
    clock: &Clock,
    ctx: &TxContext,
) {
    let staker_id = object::id(staker);
    let bm = stakers::borrow_balance_manager_mut(staker);
    let proof = bm.generate_proof_as_owner(ctx);
    // Returned funds land directly in BM custody (restricted side remains in
    // existence domain ③; no Coin is produced).
    pool.cancel_order(bm, &proof, order_id, clock, ctx);

    event::emit(OrderCanceled<B, Q> {
        staker_id,
        pool_id: object::id(pool),
        order_id,
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun withdraw_settled_core<B, Q>(
    staker: &mut BalanceManagerStaker,
    pool: &mut Pool<B, Q>,
    kyc: &KycRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    let staker_id = object::id(staker);
    let bm = stakers::borrow_balance_manager_mut(staker);
    let proof = bm.generate_proof_as_owner(ctx);
    // Restricted-side fill proceeds remain in the BM (existence domain ③);
    // withdrawal must go through the from_coin gate via withdraw<C> +
    // flows::outflow_to_token.
    pool.withdraw_settled_amounts(bm, &proof);

    event::emit(SettledWithdrawn<B, Q> {
        staker_id,
        pool_id: object::id(pool),
        addr: ctx.sender(),
        identity_id: kyc::identity_of(kyc, ctx.sender()),
        timestamp_ms: clock.timestamp_ms(),
    });
}
