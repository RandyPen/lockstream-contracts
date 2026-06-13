/// §7 IPO module: compliance constraints are parameterized per offering (CA-1: HK primary,
/// Reg S compatible = configuration item where "this offering blocks addresses including US"),
/// the system remains jurisdiction-neutral.
///
/// - Issuance form is Token (directly enters rights form); mint simultaneously writes
///   RightsLedger (§7).
/// - Phase 1 implements only M1 fixed price + oversubscribed pro-rata (ADR-012-1); M2 auction /
///   M3 off-chain bookbuilding are reserved as mode extension slots.
/// - Settlement uses claim pattern (ADR-012-2): the chain cannot iterate over all subscribers
///   without bound; mint/refund is claimed one-by-one by each user; KYC is re-checked at
///   claim time, eligibility is preserved and claim is deferred (same semantics as §8 dividends).
/// - D6 (§7.1/§7.3): subscriptions are recorded per **contributing address** (subscriptions
///   keyed by address); identity is used only for quota aggregation checks (min/max applied to
///   the total contributed amount across all addresses under the identity, §5.2 / ADR-011, to
///   prevent circumventing limits via multiple wallets); the settlement address for
///   allocation/refund/lockup table/register equals the contributing address.
/// - D7 (§7.3/§10): global pause is at deny_list level; the framework auto-blocks Coin<T>
///   transaction inputs only — this module handles Coin<R> and Token mint, which are not
///   auto-blocked, so subscribe / withdraw_subscription / close / claim / claim_refund /
///   cancel / withdraw_proceeds explicitly pass `&DenyList` to check the global pause flag
///   (current epoch scope, fail-closed).
/// - Freeze table (§5.5 / ADR-009 asset preservation): frozen addresses cannot subscribe,
///   and cannot recover funds via withdraw_subscription / claim_refund (same semantics as §8.2
///   dividend claim blocking — funds remain in escrow during freeze, claimable after unfreeze).
/// - Lock-up period = ComplianceRegistry lockup table + rule enforcement (§7.4 / ADR-012-3).
/// - Accounting identity (INV-9): Σ allocations ≤ offered_amount; escrow = Σ unclaimed refunds +
///   Σ proceeds corresponding to unclaimed allocations + unwithdrawal net proceeds + accrued but
///   unremitted platform fee; after Cancelled escrow = Σ unclaimed full refunds. Escrow never
///   goes negative.
/// - State machine is one-directional (INV-15): Pending → Open → Closed → Settled | Cancelled;
///   terminal states cannot be exited. Closed is a transient state — close() determines within
///   a single transaction whether to enter Settled or Cancelled based on soft_cap; no observable
///   Closed residency exists on-chain.
/// - §7.5 Platform fee: accrued at settlement based on the allocated proceeds [recipient
///   operations TBD (§12-3) — accrued amount is retained in escrow (recorded in fee_reserved
///   field); disbursement channel will be added per operational decision; not silently merged
///   into Issuer net proceeds].
module lockstream::offering;

use std::type_name::{Self, TypeName};
use sui::balance::{Self, Balance};
use sui::clock::Clock;
use sui::coin::{Self, Coin};
use sui::deny_list::DenyList;
use sui::event;
use sui::table::{Self, Table};
use lockstream::compliance_registry::{Self, ComplianceRegistry};
use lockstream::kyc::{Self, KycRegistry, Requirement};
use lockstream::rights_ledger::RightsLedger;

// === Error codes (6000 range, §7) ===

/// Offering configuration is invalid (inverted window, lot_size is zero, lockup bps sum ≠ 10000, etc.)
const EInvalidConfig: u64 = 6000;
/// Current status does not permit this operation (state machine: Pending → Open → Closed → Settled | Cancelled)
const EWrongStatus: u64 = 6001;
/// §7.3-1 Subscription window has not opened yet
const EWindowNotOpen: u64 = 6002;
/// §7.3-1 Subscription window has closed
const EWindowClosed: u64 = 6003;
/// §7.3-2 Window has not yet closed (close cannot be triggered early)
const EWindowNotClosed: u64 = 6004;
/// §7.1 Below per_identity.min (aggregated by identity)
const EBelowMinimum: u64 = 6005;
/// §7.1 Exceeds per_identity.max (aggregated by identity)
const EAboveMaximum: u64 = 6006;
/// §7.3-1 This offering does not allow subscription withdrawal (operational config item)
const EWithdrawalNotAllowed: u64 = 6007;
/// No subscription record found
const ENoSubscription: u64 = 6008;
/// §7.3-3 This contributing address has already claimed
const EAlreadyClaimed: u64 = 6009;
/// §7.3 / §10 Global pause is active; all operations are frozen
const EGloballyPaused: u64 = 6010;
/// Withdrawal amount exceeds the amount subscribed by this address
const EWithdrawExceedsSubscription: u64 = 6011;
/// Subscription/withdrawal amount is not an integer multiple of the lot price (M1 priced per lot)
const ENotLotAligned: u64 = 6012;
/// withdraw_proceeds: no settled (already-claimed allocation) proceeds available to withdraw
const ENoProceeds: u64 = 6013;
/// Subscription/withdrawal amount is zero
const EZeroAmount: u64 = 6014;
/// §5.5 / ADR-009 Contributing address is in the freeze table (asset preservation: cannot
/// subscribe; withdrawal/refund is blocked and deferred — same semantics as dividend claim 7002)
const ESubscriberFrozen: u64 = 6015;

// === Constants ===

/// BPS denominator shared by lockup ratio and platform fee
const BPS_DENOMINATOR: u64 = 10_000;

// === State machine (§7.1 status, INV-15 one-directional) ===

const STATUS_PENDING: u8 = 0;
const STATUS_OPEN: u8 = 1;
/// Transient state: close() determines Settled / Cancelled within a single transaction and does
/// not reside here (see module-level comments)
const STATUS_CLOSED: u8 = 2;
const STATUS_SETTLED: u8 = 3;
const STATUS_CANCELLED: u8 = 4;

// === Pricing mode (§7.2) ===

/// M1 fixed price + oversubscribed pro-rata (Phase 1 default and only implementation)
const PRICING_M1_FIXED_PRO_RATA: u8 = 0;

// === Object model (§7.1) ===

/// §7.1 One shared object per offering. T = restricted asset, R = subscription asset (e.g. USDC).
public struct Offering<phantom T, phantom R> has key {
    id: UID,
    /// §5.3 Offering-level admission, independent of asset-level (Reg S compatibility
    /// configures blocked-including-US here)
    requirement: Requirement,
    /// §7.2 Pricing mode (Phase 1 always M1)
    pricing_mode: u8,
    /// §7.1 window.open_at (ms)
    open_at: u64,
    /// §7.1 window.close_at (ms)
    close_at: u64,
    /// Total issuance amount (minimum units of T; must be an integer multiple of lot_size)
    offered_amount: u64,
    /// M1 fixed price (R per lot)
    price: u64,
    /// Number of T tokens per lot
    lot_size: u64,
    /// §7.1 per_identity.min (aggregated by identity, §5.2)
    min_per_identity: u64,
    /// §7.1 per_identity.max
    max_per_identity: u64,
    /// Minimum fundraising target (R); full refund issued if not reached
    soft_cap: u64,
    /// §7.3-1 In-window withdrawal toggle [operational config item, open question §12-3]
    allow_withdrawal: bool,
    /// §7.5 Platform fee (bps, accrued on allocated proceeds at withdraw_proceeds)
    fee_bps: u64,
    /// §7.4 Vesting schedule: list of (unlock_at, bps) entries; written to lockup table at
    /// claim time via conversion; when non-empty, bps sum must equal 10000 (full coverage);
    /// rounding remainder is merged into the last tranche (fail-closed: dust is deferred to
    /// the latest unlock rather than released early)
    lockup: vector<Tranche>,
    /// §7.5 Subscription funds held in escrow; Issuer cannot touch them before settlement
    escrow: Balance<R>,
    /// Current total subscribed amount (R; always an integer multiple of price)
    total_subscribed: u64,
    /// D6: contributing address → per-subscription record (identity used only for quota
    /// aggregation checks)
    subscriptions: Table<address, SubInfo>,
    /// §5.2 / ADR-012: identity_id → cumulative contributed amount for this identity in this
    /// offering (authoritative ledger). Identity quota is permanently consumed cumulatively,
    /// decoupled from the KYC address set — kyc::unbind changing the address set does not
    /// affect this ledger (invariant: unbind does not restore quota; only in-window
    /// withdraw_subscription refunds restore quota). Eliminates the original addresses_of
    /// traversal (O(1) table lookup, also removes gas hazard).
    identity_subscribed: Table<vector<u8>, u64>,
    /// Allocation proceeds that have been claimed and settled but not yet withdrawn by the
    /// Issuer (R, gross amount including fee)
    proceeds_accrued: u64,
    /// §7.5 Platform fee that has been accrued and retained in escrow, pending disbursement
    /// per operational decision (see module-level comments)
    fee_reserved: u64,
    /// §7.5 Lifetime sum of all gross proceeds processed by withdraw_proceeds. The platform fee
    /// is floored ONCE over this cumulative gross (fee_reserved = floor(gross_withdrawn_total *
    /// fee_bps / 10000)), so splitting withdrawals across multiple calls no longer repeatedly
    /// floors per call — the floored remainder is no longer leaked into Issuer net proceeds
    /// (OFF-M1).
    gross_withdrawn_total: u64,
    status: u8,
}

/// §7.1 Vesting schedule tranche: unlocks bps/10000 proportion at unlock_at timestamp.
public struct Tranche has copy, drop, store {
    unlock_at: u64,
    bps: u64,
}

/// §7.1 Per-contributing-address subscription record (D6).
public struct SubInfo has store {
    /// identity_id recorded at subscription time (§8.4 reporting data; refund events do not
    /// depend on current KYC status)
    identity_id: vector<u8>,
    /// Amount deposited into escrow by this address (R; always an integer multiple of price)
    amount: u64,
    /// §7.3-3 Whether already claimed (Settled: claimed allocation / Cancelled: claimed refund)
    claimed: bool,
}

// === Events (§8.4 reporting data: identity_id + gross amount + timestamp) ===

/// §7.1 Offering created
public struct OfferingCreated has copy, drop {
    offering: ID,
    offered_amount: u64,
    price: u64,
    lot_size: u64,
    open_at: u64,
    close_at: u64,
    soft_cap: u64,
    timestamp_ms: u64,
    /// Coin type address (0x<pkg>::<module>::<TYPE>) of the offered asset T; the canonical CA
    /// for off-chain indexing.
    ca: TypeName,
    /// Coin type address of the raise/subscription currency R.
    raise_ca: TypeName,
}

/// §7.3-1 Subscription placed.
/// Generic over (T, R) so indexers can filter by MoveEventType<...::Subscribed<T, R>> per asset/raise pair.
public struct Subscribed<phantom T, phantom R> has copy, drop {
    offering: ID,
    addr: address,
    identity_id: vector<u8>,
    /// Amount deposited in this transaction (R, gross)
    amount: u64,
    /// Cumulative subscribed amount for this identity (sum across all addresses under it)
    identity_total: u64,
    timestamp_ms: u64,
}

/// §7.3-1 In-window withdrawal.
/// Generic over (T, R) for per-asset event filtering.
public struct SubscriptionWithdrawn<phantom T, phantom R> has copy, drop {
    offering: ID,
    addr: address,
    identity_id: vector<u8>,
    amount: u64,
    identity_total: u64,
    timestamp_ms: u64,
}

/// §7.3-2 Closed: settled = false means soft_cap was not reached and the offering transitions
/// to Cancelled for full refunds.
/// Generic over (T, R) for per-asset event filtering.
public struct OfferingClosed<phantom T, phantom R> has copy, drop {
    offering: ID,
    total_subscribed: u64,
    settled: bool,
    timestamp_ms: u64,
}

/// §7.3-3 Allocation claimed (mint Token + lockup table + refund excess R).
/// Generic over (T, R) for per-asset event filtering.
public struct AllocationClaimed<phantom T, phantom R> has copy, drop {
    offering: ID,
    addr: address,
    identity_id: vector<u8>,
    /// Allocated Token amount (gross)
    token_amount: u64,
    /// Amount entered into the lockup table per §7.4 vesting schedule
    locked_amount: u64,
    /// Excess subscription funds refunded (R)
    refund_amount: u64,
    timestamp_ms: u64,
}

/// §7.3-2 / §7.5 Full refund claim after cancellation (claimable indefinitely; no forfeiture
/// clause).
/// Generic over (T, R) for per-asset event filtering.
public struct RefundClaimed<phantom T, phantom R> has copy, drop {
    offering: ID,
    addr: address,
    identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// §7.3-4 Issuer withdraws fundraising proceeds (claimable in batches as claims settle;
/// event emitted per withdrawal).
/// Generic over (T, R) for per-asset event filtering.
public struct ProceedsWithdrawn<phantom T, phantom R> has copy, drop {
    offering: ID,
    /// Withdrawn amount (net of platform fee)
    amount: u64,
    /// §7.5 Incremental platform fee accrued in this withdrawal (retained in escrow; OFF-M1: the
    /// fee is floored once over cumulative gross, so this is the per-call delta and the
    /// fee_amount values sum correctly across multiple withdrawals; see module-level comments)
    fee_amount: u64,
    timestamp_ms: u64,
}

/// §7.3 Issuer cancels before Settled (transitions to full-refund channel).
/// Generic over (T, R) for per-asset event filtering.
public struct OfferingCancelled<phantom T, phantom R> has copy, drop {
    offering: ID,
    timestamp_ms: u64,
}

// === Offering management (Issuer role, §7.6) ===

/// §7.1 Create an offering (Issuer role only, asserted via ComplianceRegistry).
/// Phase 1 pricing mode is fixed to M1 (ADR-012-1). Shares the Offering and returns its ID.
///
/// Configuration validation (violation causes EInvalidConfig, fail-closed):
/// - price / lot_size / offered_amount > 0; offered_amount is an integer multiple of lot_size;
/// - open_at < close_at and close_at is in the future;
/// - min_per_identity ≤ max_per_identity, max_per_identity > 0;
/// - fee_bps ≤ 10000;
/// - when lockup is non-empty: each tranche bps > 0 and total sum equals 10000 (full coverage).
public fun create_offering<T, R>(
    registry: &ComplianceRegistry<T>,
    requirement: Requirement,
    open_at: u64,
    close_at: u64,
    offered_amount: u64,
    price: u64,
    lot_size: u64,
    min_per_identity: u64,
    max_per_identity: u64,
    soft_cap: u64,
    allow_withdrawal: bool,
    fee_bps: u64,
    lockup: vector<Tranche>,
    clock: &Clock,
    ctx: &mut TxContext,
): ID {
    compliance_registry::assert_issuer(registry, ctx.sender());

    let now = clock.timestamp_ms();
    assert!(price > 0 && lot_size > 0, EInvalidConfig);
    assert!(offered_amount > 0 && offered_amount % lot_size == 0, EInvalidConfig);
    assert!(open_at < close_at && close_at > now, EInvalidConfig);
    assert!(min_per_identity <= max_per_identity && max_per_identity > 0, EInvalidConfig);
    assert!(fee_bps <= BPS_DENOMINATOR, EInvalidConfig);
    if (!lockup.is_empty()) {
        let mut bps_sum = 0;
        lockup.do_ref!(|tranche| {
            assert!(tranche.bps > 0, EInvalidConfig);
            bps_sum = bps_sum + tranche.bps;
        });
        assert!(bps_sum == BPS_DENOMINATOR, EInvalidConfig);
    };

    let offering = Offering<T, R> {
        id: object::new(ctx),
        requirement,
        pricing_mode: PRICING_M1_FIXED_PRO_RATA,
        open_at,
        close_at,
        offered_amount,
        price,
        lot_size,
        min_per_identity,
        max_per_identity,
        soft_cap,
        allow_withdrawal,
        fee_bps,
        lockup,
        escrow: balance::zero(),
        total_subscribed: 0,
        subscriptions: table::new(ctx),
        identity_subscribed: table::new(ctx),
        proceeds_accrued: 0,
        fee_reserved: 0,
        gross_withdrawn_total: 0,
        status: STATUS_PENDING,
    };
    let offering_id = object::id(&offering);
    transfer::share_object(offering);

    event::emit(OfferingCreated {
        offering: offering_id,
        offered_amount,
        price,
        lot_size,
        open_at,
        close_at,
        soft_cap,
        timestamp_ms: now,
        ca: type_name::with_defining_ids<T>(),
        raise_ca: type_name::with_defining_ids<R>(),
    });
    offering_id
}

/// §7.1 Construct a vesting tranche.
public fun new_tranche(unlock_at: u64, bps: u64): Tranche {
    Tranche { unlock_at, bps }
}

/// §7.3 Issuer may cancel before Settled, transitioning to the full-refund channel
/// (claim_refund). Cancellable states: Pending / Open (close transitions to a terminal state
/// within a single transaction, so before Settled means Pending / Open); terminal states
/// cannot be cancelled again (INV-15). Global pause freezes this operation (D7).
public fun cancel<T, R>(
    offering: &mut Offering<T, R>,
    registry: &ComplianceRegistry<T>,
    deny_list: &DenyList,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_not_paused<T>(deny_list, ctx);
    compliance_registry::assert_issuer(registry, ctx.sender());
    assert!(
        offering.status == STATUS_PENDING || offering.status == STATUS_OPEN,
        EWrongStatus,
    );
    offering.status = STATUS_CANCELLED;
    event::emit(OfferingCancelled<T, R> {
        offering: object::id(offering),
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §7.3-4 Issuer withdraws fundraising proceeds after Settled (net of §7.5 platform fee).
///
/// Withdrawal cadence follows claim settlement (INV-9: escrow contains "proceeds corresponding
/// to unclaimed allocations" — allocation proceeds cannot be withdrawn before the holder claims,
/// otherwise escrow would go negative during KYC-expiry deferral periods): each call withdraws
/// all proceeds settled by claims up to that point; may be called multiple times. Aborts with
/// ENoProceeds when no new settled proceeds are available. Platform fee is accrued on the gross
/// amount and retained in escrow (see module-level comments). Global pause freezes this
/// operation (D7). Milestone-based staged release [TBD, §12-3].
public fun withdraw_proceeds<T, R>(
    offering: &mut Offering<T, R>,
    registry: &ComplianceRegistry<T>,
    deny_list: &DenyList,
    clock: &Clock,
    ctx: &mut TxContext,
): Coin<R> {
    assert_not_paused<T>(deny_list, ctx);
    compliance_registry::assert_issuer(registry, ctx.sender());
    assert!(offering.status == STATUS_SETTLED, EWrongStatus);
    let gross = offering.proceeds_accrued;
    assert!(gross > 0, ENoProceeds);
    offering.proceeds_accrued = 0;

    // OFF-M1: floor the platform fee ONCE over cumulative gross, not per call. fee_reserved is
    // kept equal to floor(gross_withdrawn_total * fee_bps / 10000); this call's incremental fee
    // is the difference. This is monotone (fee ≥ 0, since gross_withdrawn_total only grows) and
    // never over-withdraws (0 ≤ fee ≤ gross), so the floored remainder accrues to the platform
    // fee instead of silently inflating Issuer net proceeds. After the final withdrawal
    // fee_reserved == floor(Σgross * fee_bps / 10000) exactly, independent of the split.
    // fee_bps ≤ 10000 ⟹ fee_total ≤ gross_withdrawn_total; u128 intermediate value prevents
    // gross × bps overflow of u64.
    let new_gross_total = offering.gross_withdrawn_total + gross;
    let fee_total =
        ((new_gross_total as u128) * (offering.fee_bps as u128) / (BPS_DENOMINATOR as u128)) as u64;
    let fee = fee_total - offering.fee_reserved;
    let net = gross - fee;
    offering.fee_reserved = fee_total;
    offering.gross_withdrawn_total = new_gross_total;

    event::emit(ProceedsWithdrawn<T, R> {
        offering: object::id(offering),
        amount: net,
        fee_amount: fee,
        timestamp_ms: clock.timestamp_ms(),
    });
    coin::from_balance(offering.escrow.split(net), ctx)
}

// === Subscription and settlement (§7.3, M1) ===

/// §7.3-1 Subscribe (validation order is fail-closed):
/// 1. Global pause check (D7/§10, freezes all operations);
/// 2. Status is Pending/Open and within window (first successful subscription advances
///    Pending to Open);
/// 3. Amount is non-zero and an integer multiple of price (R per lot) (M1 priced per lot);
/// 4. sender is not in the freeze table (§5.5 / ADR-009 asset preservation, ESubscriberFrozen);
/// 5. assert_eligible(kyc, sender, offering.requirement) (offering-level admission);
/// 6. Quota check aggregated by identity: min/max applied to the total contributed amount
///    across all addresses under the same identity, to prevent circumventing limits via wallet
///    switching (§5.2 / INV-10);
/// 7. Payment deposited into escrow, recorded per contributing address (D6; may be topped up
///    within the window).
public fun subscribe<T, R>(
    offering: &mut Offering<T, R>,
    registry: &ComplianceRegistry<T>,
    kyc: &KycRegistry,
    deny_list: &DenyList,
    payment: Coin<R>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_not_paused<T>(deny_list, ctx);
    assert!(
        offering.status == STATUS_PENDING || offering.status == STATUS_OPEN,
        EWrongStatus,
    );
    let now = clock.timestamp_ms();
    assert!(now >= offering.open_at, EWindowNotOpen);
    assert!(now < offering.close_at, EWindowClosed);

    let amount = payment.value();
    assert!(amount > 0, EZeroAmount);
    assert!(amount % offering.price == 0, ENotLotAligned);

    let sender = ctx.sender();
    assert!(!compliance_registry::is_frozen(registry, sender), ESubscriberFrozen);
    kyc::assert_eligible(kyc, sender, &offering.requirement, clock);
    let identity_id = kyc::identity_of(kyc, sender);

    // M-2: if this address previously subscribed under a different identity (mid-window
    // re-attestation: unbind + re-attest), migrate its existing contribution from the old
    // identity bucket to the new one. Without this, the address's prior amount stays stranded
    // under the old identity (INV-10 quota drift) while sub.amount is overwritten to the new
    // identity below — leaving identity_subscribed[new] < sub.amount and underflow-aborting
    // withdraw_subscription. After migration, sub.amount is always fully attributed to
    // sub.identity_id, so identity_subscribed[id] == Σ sub.amount over addresses under id.
    if (offering.subscriptions.contains(sender)) {
        let old_id = offering.subscriptions.borrow(sender).identity_id;
        let addr_prior = offering.subscriptions.borrow(sender).amount;
        if (old_id != identity_id && addr_prior > 0) {
            let old_bucket = *offering.identity_subscribed.borrow(old_id);
            *offering.identity_subscribed.borrow_mut(old_id) = old_bucket - addr_prior;
            if (offering.identity_subscribed.contains(identity_id)) {
                let new_bucket = *offering.identity_subscribed.borrow(identity_id);
                *offering.identity_subscribed.borrow_mut(identity_id) = new_bucket + addr_prior;
            } else {
                offering.identity_subscribed.add(identity_id, addr_prior);
            };
        };
    };

    // §5.2 / INV-10: identity aggregated quota uses the Offering's internal ledger (authoritative;
    // decoupled from KYC address set — unbind does not zero this ledger). prior = cumulative
    // amount contributed by this identity in this offering so far.
    let prior = if (offering.identity_subscribed.contains(identity_id)) {
        *offering.identity_subscribed.borrow(identity_id)
    } else {
        0
    };
    let identity_total = prior + amount;
    assert!(identity_total >= offering.min_per_identity, EBelowMinimum);
    assert!(identity_total <= offering.max_per_identity, EAboveMaximum);

    // Advance state machine Pending → Open (INV-15, one-directional)
    if (offering.status == STATUS_PENDING) {
        offering.status = STATUS_OPEN;
    };

    offering.escrow.join(payment.into_balance());
    offering.total_subscribed = offering.total_subscribed + amount;
    // Write back identity internal ledger (authoritative: prior + amount, decoupled from KYC
    // address set)
    if (offering.identity_subscribed.contains(identity_id)) {
        *offering.identity_subscribed.borrow_mut(identity_id) = identity_total;
    } else {
        offering.identity_subscribed.add(identity_id, identity_total);
    };
    if (offering.subscriptions.contains(sender)) {
        let sub = offering.subscriptions.borrow_mut(sender);
        sub.amount = sub.amount + amount;
        // If the address entry's identity changed due to revocation and re-attestation,
        // the recorded identity_id tracks the current KYC state
        sub.identity_id = identity_id;
    } else {
        offering.subscriptions.add(sender, SubInfo { identity_id, amount, claimed: false });
    };

    event::emit(Subscribed<T, R> {
        offering: object::id(offering),
        addr: sender,
        identity_id,
        amount,
        identity_total,
        timestamp_ms: now,
    });
}

/// §7.3-1 In-window withdrawal (only for offerings with allow_withdrawal = true).
/// Refunds the subscription funds of sender (contributing address, D6); withdrawal amount
/// must be an integer multiple of price. After withdrawal, the identity's aggregated remaining
/// balance must be 0 or ≥ min_per_identity (INV-10 applies post-withdrawal as well).
/// Withdrawal is a risk-reduction action to recover one's own funds; offering-level Requirement
/// is not re-checked (same scope as §7.5 refund); global pause still freezes (D7); frozen
/// addresses are blocked and deferred (§5.5 asset preservation, ESubscriberFrozen — funds
/// remain in escrow during compliance enforcement).
public fun withdraw_subscription<T, R>(
    offering: &mut Offering<T, R>,
    registry: &ComplianceRegistry<T>,
    // After identity self-accounting, withdrawal validation no longer depends on the KYC
    // address set; retained as a parameter to maintain ABI stability.
    _kyc: &KycRegistry,
    deny_list: &DenyList,
    amount: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): Coin<R> {
    assert_not_paused<T>(deny_list, ctx);
    assert!(!compliance_registry::is_frozen(registry, ctx.sender()), ESubscriberFrozen);
    assert!(offering.allow_withdrawal, EWithdrawalNotAllowed);
    assert!(
        offering.status == STATUS_PENDING || offering.status == STATUS_OPEN,
        EWrongStatus,
    );
    let now = clock.timestamp_ms();
    assert!(now < offering.close_at, EWindowClosed);

    assert!(amount > 0, EZeroAmount);
    assert!(amount % offering.price == 0, ENotLotAligned);

    let sender = ctx.sender();
    assert!(offering.subscriptions.contains(sender), ENoSubscription);
    assert!(
        offering.subscriptions.borrow(sender).amount >= amount,
        EWithdrawExceedsSubscription,
    );

    // INV-10: post-withdrawal identity aggregated balance must not fall into the (0, min)
    // interval. Identity account uses the internal ledger (funds and quota are refunded
    // together: withdrawal is an in-window refund that simultaneously reduces the cumulative
    // identity consumption).
    let identity_id = offering.subscriptions.borrow(sender).identity_id;
    let identity_total = *offering.identity_subscribed.borrow(identity_id) - amount;
    assert!(
        identity_total == 0 || identity_total >= offering.min_per_identity,
        EBelowMinimum,
    );

    let sub = offering.subscriptions.borrow_mut(sender);
    sub.amount = sub.amount - amount;
    if (sub.amount == 0) {
        // Full withdrawal: remove the record to avoid zero-amount entries occupying the claim
        // slot
        let SubInfo { .. } = offering.subscriptions.remove(sender);
    };
    offering.total_subscribed = offering.total_subscribed - amount;
    // Refund restores quota: write back the reduced identity cumulative amount; if reduced to 0,
    // retain the 0-valued key (do not delete — consistent with view queries and subsequent
    // subscriptions; avoids a remove branch; semantics: "previously subscribed, now 0 remaining").
    // Key must exist: sender has a subscription ⟹ the account was created during subscribe.
    *offering.identity_subscribed.borrow_mut(identity_id) = identity_total;

    event::emit(SubscriptionWithdrawn<T, R> {
        offering: object::id(offering),
        addr: sender,
        identity_id,
        amount,
        identity_total,
        timestamp_ms: now,
    });
    coin::from_balance(offering.escrow.split(amount), ctx)
}

/// §7.3-2 Close (anyone may trigger after the window deadline):
/// - Total subscribed < soft_cap → Cancelled; enters full-refund channel;
/// - Otherwise → Settled; allocation ratio = min(1, offered / subscribed); rounded down to
///   whole lots by lot_size; remainder is included in the refund. Deterministic computation
///   (no randomness); each address's allocation is derived from the total_subscribed fixed at
///   close time, computed individually at claim time.
/// State machine is one-directional (INV-15): repeated close / close in terminal state always
/// returns EWrongStatus; no double-settlement surface.
public fun close<T, R>(
    offering: &mut Offering<T, R>,
    deny_list: &DenyList,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_not_paused<T>(deny_list, ctx);
    assert!(
        offering.status == STATUS_PENDING || offering.status == STATUS_OPEN,
        EWrongStatus,
    );
    let now = clock.timestamp_ms();
    assert!(now >= offering.close_at, EWindowNotClosed);

    let settled = offering.total_subscribed >= offering.soft_cap;
    offering.status = if (settled) STATUS_SETTLED else STATUS_CANCELLED;

    event::emit(OfferingClosed<T, R> {
        offering: object::id(offering),
        total_subscribed: offering.total_subscribed,
        settled,
        timestamp_ms: now,
    });
}

/// §7.3-3 Claim allocation (claim pattern; no unbounded on-chain traversal; per contributing
/// address, D6):
/// 1. Global pause check (D7);
/// 2. Status is Settled; this address has a subscription and has not yet claimed;
/// 3. KYC validity is re-checked at claim time (assert_eligible, offering-level Requirement)
///    — if KYC expires/is revoked after subscription, allocation eligibility is preserved and
///    the claim is deferred (same semantics as §8 dividends; freeze table applies likewise,
///    enforced by mint_internal);
/// 4. Token<T> is minted to sender via ComplianceRegistry::mint_internal and atomically
///    written to RightsLedger;
/// 5. Lockup table entries are recorded per offering.lockup schedule (§7.4; rounding remainder
///    merged into last tranche);
/// 6. Excess subscription funds are refunded (pro-rata remainder, transferred to sender);
/// 7. Proceeds corresponding to the allocation are settled as Issuer-withdrawable proceeds
///    (INV-9).
#[allow(lint(self_transfer))]
public fun claim<T, R>(
    offering: &mut Offering<T, R>,
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    deny_list: &DenyList,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_not_paused<T>(deny_list, ctx);
    assert!(offering.status == STATUS_SETTLED, EWrongStatus);

    let sender = ctx.sender();
    assert!(offering.subscriptions.contains(sender), ENoSubscription);
    assert!(!offering.subscriptions.borrow(sender).claimed, EAlreadyClaimed);
    // ADR-012-2: re-check KYC at claim time (offering-level Requirement); abort on failure so
    // the record stays unclaimed; claim deferred until eligibility is restored
    kyc::assert_eligible(kyc, sender, &offering.requirement, clock);
    let identity_id = kyc::identity_of(kyc, sender);

    let sub = offering.subscriptions.borrow_mut(sender);
    sub.claimed = true;
    let subscribed = sub.amount;
    let (token_amount, cost, refund_amount) = compute_allocation(
        offering.offered_amount,
        offering.price,
        offering.lot_size,
        offering.total_subscribed,
        subscribed,
    );

    // Mint + register in shareholder ledger (atomic; internally includes dividend settlement
    // hook and freeze table check)
    if (token_amount > 0) {
        compliance_registry::mint_internal(registry, ledger, token_amount, sender, ctx);
    };

    // §7.4 Write lockup table: split allocation by vesting schedule; rounding remainder merged
    // into last tranche
    let locked_amount = if (token_amount > 0 && !offering.lockup.is_empty()) {
        let n = offering.lockup.length();
        let mut tranches = vector[];
        let mut assigned = 0;
        let mut i = 0;
        while (i < n) {
            let tranche = &offering.lockup[i];
            let amount = if (i == n - 1) {
                token_amount - assigned
            } else {
                ((token_amount as u128) * (tranche.bps as u128) /
                    (BPS_DENOMINATOR as u128)) as u64
            };
            assigned = assigned + amount;
            if (amount > 0) {
                tranches.push_back(
                    compliance_registry::new_lockup_tranche(tranche.unlock_at, amount),
                );
            };
            i = i + 1;
        };
        compliance_registry::add_lockups(registry, sender, tranches);
        token_amount
    } else {
        0
    };

    // INV-9: allocation proceeds settled as Issuer-withdrawable proceeds; excess refunded to
    // contributing address
    offering.proceeds_accrued = offering.proceeds_accrued + cost;
    if (refund_amount > 0) {
        // Code standard (open-side Coin payments should use coin::send_funds into address
        // balance); migration deferred: test_scenario currently lacks address balance assertion
        // tools, so migrating would lose the on-arrival (amount + recipient address) assertion
        // and create a test blind spot; will switch once the framework adds test support.
        // See technical-design.md §8.2 implementation notes.
        transfer::public_transfer(
            coin::from_balance<R>(offering.escrow.split(refund_amount), ctx),
            sender,
        );
    };

    event::emit(AllocationClaimed<T, R> {
        offering: object::id(offering),
        addr: sender,
        identity_id,
        token_amount,
        locked_amount,
        refund_amount,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §7.3-2 / §7.5 Full refund claim after Cancelled (claim pattern; per contributing address,
/// D6; claimable indefinitely; no forfeiture clause). Refund is a risk-reduction channel to
/// recover one's own funds; KYC eligibility is not re-checked (identity_id taken from the
/// value recorded at subscription time); global pause still freezes (D7); frozen addresses
/// are blocked and deferred (§5.5 asset preservation, ESubscriberFrozen; same scope as
/// withdrawal).
public fun claim_refund<T, R>(
    offering: &mut Offering<T, R>,
    registry: &ComplianceRegistry<T>,
    deny_list: &DenyList,
    clock: &Clock,
    ctx: &mut TxContext,
): Coin<R> {
    assert_not_paused<T>(deny_list, ctx);
    assert!(offering.status == STATUS_CANCELLED, EWrongStatus);

    let sender = ctx.sender();
    assert!(!compliance_registry::is_frozen(registry, sender), ESubscriberFrozen);
    assert!(offering.subscriptions.contains(sender), ENoSubscription);
    let sub = offering.subscriptions.borrow_mut(sender);
    assert!(!sub.claimed, EAlreadyClaimed);
    sub.claimed = true;
    let amount = sub.amount;
    let identity_id = sub.identity_id;

    event::emit(RefundClaimed<T, R> {
        offering: object::id(offering),
        addr: sender,
        identity_id,
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });
    coin::from_balance(offering.escrow.split(amount), ctx)
}

// === Views ===

/// Current status (compare against status_* constant accessors).
public fun status<T, R>(offering: &Offering<T, R>): u8 {
    offering.status
}

/// Current total subscribed amount (R).
public fun total_subscribed<T, R>(offering: &Offering<T, R>): u64 {
    offering.total_subscribed
}

/// Subscribed amount for a contributing address (R); returns 0 if no record exists (D6
/// per-address scope).
public fun subscription_of<T, R>(offering: &Offering<T, R>, addr: address): u64 {
    if (!offering.subscriptions.contains(addr)) return 0;
    offering.subscriptions.borrow(addr).amount
}

/// Whether a contributing address has already claimed (Settled allocation / Cancelled refund);
/// returns false if no record exists.
public fun has_claimed<T, R>(offering: &Offering<T, R>, addr: address): bool {
    if (!offering.subscriptions.contains(addr)) return false;
    offering.subscriptions.borrow(addr).claimed
}

/// §5.2 Cumulative subscribed amount for an identity (authoritative Offering internal ledger;
/// O(1) table lookup; decoupled from KYC address set). Returns 0 if no record exists. unbind
/// does not affect this value (quota is permanently consumed cumulatively; INV-10 scope).
public fun identity_subscription_of<T, R>(
    offering: &Offering<T, R>,
    identity_id: vector<u8>,
): u64 {
    if (!offering.identity_subscribed.contains(identity_id)) return 0;
    *offering.identity_subscribed.borrow(identity_id)
}

/// §7.3-2 Allocation preview: computes (allocated Token amount, refund amount) for a
/// contributing address based on current total subscribed. Dynamic preview while window is open;
/// equals the final claim amount after close. Returns (0, 0) if no record exists.
public fun allocation_of<T, R>(offering: &Offering<T, R>, addr: address): (u64, u64) {
    if (!offering.subscriptions.contains(addr)) return (0, 0);
    let (token_amount, _cost, refund) = compute_allocation(
        offering.offered_amount,
        offering.price,
        offering.lot_size,
        offering.total_subscribed,
        offering.subscriptions.borrow(addr).amount,
    );
    (token_amount, refund)
}

/// Offering-level Requirement.
public fun requirement<T, R>(offering: &Offering<T, R>): Requirement {
    offering.requirement
}

/// Current escrow balance (R; used in INV-9 invariant tests).
public fun escrow_value<T, R>(offering: &Offering<T, R>): u64 {
    offering.escrow.value()
}

/// Settled proceeds available for Issuer withdrawal (R, gross amount including fee).
public fun proceeds_accrued<T, R>(offering: &Offering<T, R>): u64 {
    offering.proceeds_accrued
}

/// §7.5 Platform fee accrued and retained in escrow, pending disbursement per operational
/// decision.
public fun fee_reserved<T, R>(offering: &Offering<T, R>): u64 {
    offering.fee_reserved
}

/// §7.5 Lifetime sum of all gross proceeds processed by withdraw_proceeds (OFF-M1). The platform
/// fee is floored once over this cumulative gross: fee_reserved == floor(gross_withdrawn_total *
/// fee_bps / 10000) after every withdrawal.
public fun gross_withdrawn_total<T, R>(offering: &Offering<T, R>): u64 {
    offering.gross_withdrawn_total
}

// === Status constant accessors (for tests / indexer) ===

public fun status_pending(): u8 { STATUS_PENDING }

public fun status_open(): u8 { STATUS_OPEN }

/// Transient state (see module-level comments); not observable on-chain; numbering preserved
/// to fix event/state semantics.
public fun status_closed(): u8 { STATUS_CLOSED }

public fun status_settled(): u8 { STATUS_SETTLED }

public fun status_cancelled(): u8 { STATUS_CANCELLED }

/// §7.2 Pricing mode constant: M1 fixed price + oversubscribed pro-rata.
public fun pricing_m1_fixed_pro_rata(): u8 { PRICING_M1_FIXED_PRO_RATA }

// === Internal ===

/// D7 / §10: global pause flag check (deny_list v2 current epoch scope, consistent with §8
/// dividends).
fun assert_not_paused<T>(deny_list: &DenyList, ctx: &TxContext) {
    assert!(
        !coin::deny_list_v2_is_global_pause_enabled_current_epoch<T>(deny_list, ctx),
        EGloballyPaused,
    );
}


/// §7.3-2 M1 allocation core (deterministic; all rounding is floor; INV-9):
/// - Subscriber's lot count = subscribed / price (subscribe enforces alignment);
/// - Not oversubscribed (total subscription lots ≤ offered lots) → full allocation;
/// - Oversubscribed → alloc_lots = floor(sub_lots × offered_lots / total_lots);
///   Σ floor ≤ offered_lots ⟹ Σ allocations ≤ offered_amount (no over-issuance);
/// - Returns (allocated T amount, allocation proceeds R, refund R); invariant:
///   cost + refund = subscribed (Σ retained + Σ refunded = Σ contributed).
fun compute_allocation(
    offered_amount: u64,
    price: u64,
    lot_size: u64,
    total_subscribed: u64,
    subscribed: u64,
): (u64, u64, u64) {
    let sub_lots = subscribed / price;
    let offered_lots = offered_amount / lot_size;
    let total_lots = total_subscribed / price;
    let alloc_lots = if (total_lots <= offered_lots) {
        sub_lots
    } else {
        // u128 intermediate value prevents sub_lots × offered_lots overflow of u64; floor
        // division (ADR-012-1)
        ((sub_lots as u128) * (offered_lots as u128) / (total_lots as u128)) as u64
    };
    let token_amount = alloc_lots * lot_size;
    let cost = alloc_lots * price;
    (token_amount, cost, subscribed - cost)
}
