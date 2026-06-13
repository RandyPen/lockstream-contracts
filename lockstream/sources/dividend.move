/// §8 Dividend module: eligibility = Token balance on RightsLedger at record date
/// (including locked balances, §7.4 — the lock restricts transfer, not rights).
/// Coin-form holdings carry no dividend rights
/// (ADR-006; denominator = arithmetic representation of total rights-form supply).
/// Dividend asset is an ordinary Coin (e.g. USDC); it does not need to be in token form.
///
/// - §8.1 (ADR-013): dividend-per-share accumulation index; the index and pending amounts
///   reside in RightsLedger (§8.5) and are settled on every ledger balance write — O(1),
///   unbounded rounds. This module is the process layer on top: role assertions,
///   pause flag, KYC/freeze checks, events.
/// - record date = on-chain timestamp of the distribute transaction (declare-and-execute);
///   advance announcements are handled off-chain / via events.
/// - §8.2: eligibility and claiming are decoupled — pending accrual ignores KYC;
///   claiming is blocked by expired/revoked KYC or a freeze-table entry, but resumes
///   after recovery and the full accrued amount is preserved.
/// - **D3 ruling (§8.2): no unclaimed-dividend sweep (reclaim) mechanism in Phase 1** —
///   claim_deadline conflicts with the accumulation index: after pending amounts are
///   merged across rounds there is no per-round attribution, so per-distribution
///   expiry sweep cannot be computed. Unclaimed dividends are held indefinitely
///   (consistent with §7.5 refunds). The skeleton sweep function, DividendSwept event,
///   and the claim_deadline parameter of distribute have all been removed per D3;
///   if legal requires reclaim (Hong Kong practice: unclaimed dividends are a debt to
///   shareholders, articles typically provide for forfeiture after 6 years), a
///   per-round accounting extension must be designed as a separate work item.
///   Error codes 7003/7004 are reserved as placeholders (see error-code section comments).
/// - D7 ruling: process functions explicitly receive &DenyList; distribute / claim both
///   check the global pause flag (§10: IPO/dividend flows check pause flag, freezing all
///   operations; pause semantics follow deny_list v2 current-epoch convention, fail-closed).
/// - §8.4 scrip dividend (shares-in-lieu) not implemented in Phase 1; interface slot
///   reserved [TBD: issuer configuration].
module lockstream::dividend;

use std::type_name;
use sui::clock::Clock;
use sui::coin::{Self, Coin};
use sui::deny_list::DenyList;
use sui::event;
use lockstream::compliance_registry::{Self, ComplianceRegistry};
use lockstream::kyc::{Self, KycRegistry};
use lockstream::rights_ledger::{Self, RightsLedger};

// === Error codes (7000 range, §8) ===

/// Distribution amount is zero
const EZeroDistribution: u64 = 7000;
/// claim: nothing to claim
const ENothingToClaim: u64 = 7001;
/// claim: claimer is in the asset freeze table (ADR-009, claim deferred;
/// pending continues to accrue, §8.2)
const EClaimerFrozen: u64 = 7002;
// 7003 EDeadlineNotSet / 7004 EDeadlineNotReached: reserved for sweep (unclaimed reclaim);
// D3 ruling — no reclaim mechanism in Phase 1. Error codes are placeholder-reserved and
// not activated. Reuse when implementing sweep under per-round accounting extension
// (separate work item); do not repurpose for other uses.
/// Global pause is active (§10, distribute / claim are both rejected)
const EGloballyPaused: u64 = 7005;
/// DIV-M1 distribute of a coin type (R) that is not on the Guardian-curated dividend whitelist.
/// The whitelist gates which coin types may ever be distributed; combined with
/// rights_ledger::MAX_DIVIDEND_ASSETS it bounds settle_all (the unbounded-N transfer-DoS fix).
const EDividendTokenNotWhitelisted: u64 = 7006;

// === Events (§8.4 tax-reporting substrate: identity_id, gross amount, timestamp) ===

/// §8.1 Distribution. timestamp_ms is the record date (declare-and-execute, ADR-013).
/// Global event has no single identity; per-user income is aggregated via DividendClaimed
/// and ledger events.
/// D3: no claim_deadline field — unclaimed dividends in Phase 1 are held indefinitely (§8.2).
/// Generic over (T, R): indexers filter by MoveEventType<...::DividendDistributed<T, R>> per
/// asset and payout currency. The former `token: TypeName` field is dropped — R is now the
/// generic filter dimension, so duplicating it as a property is redundant.
public struct DividendDistributed<phantom T, phantom R> has copy, drop {
    ledger: ID,
    /// Gross distribution amount (R; equals net amount when the on-chain distribute call
    /// already receives the net — withholding mapped in the upstream custody layer, §8.4)
    gross_amount: u64,
    /// Snapshot denominator (total supply on the ledger at record date = total rights-form
    /// supply, ADR-006)
    total_supply: u64,
    /// Updated global accumulation index
    acc_per_share: u128,
    /// record date
    timestamp_ms: u64,
}

/// §8.2 Claim.
/// Generic over (T, R): indexers filter by MoveEventType<...::DividendClaimed<T, R>> per asset
/// and payout currency. The former `token: TypeName` field is dropped — R is now the generic
/// filter dimension, so duplicating it as a property is redundant.
public struct DividendClaimed<phantom T, phantom R> has copy, drop {
    ledger: ID,
    claimer: address,
    identity_id: vector<u8>,
    /// Gross claimed amount (R)
    gross_amount: u64,
    timestamp_ms: u64,
}

// D3: DividendSwept event removed together with sweep (no reclaim mechanism in Phase 1,
// see module-level comments).

/// DIV-M1 Guardian added a coin type to the dividend whitelist (admin action; no Clock in the
/// entry-point signature, so no timestamp — the emitting transaction is the on-chain record).
/// Generic over T (asset-level management): indexers filter by MoveEventType per asset. The
/// whitelisted coin type R is the data payload (not the filter dimension here), so it is kept as
/// the `token: TypeName` property rather than promoted to a generic parameter.
public struct DividendTokenWhitelisted<phantom T> has copy, drop {
    ledger: ID,
    token: std::type_name::TypeName,
}

/// DIV-M1 Guardian removed a coin type from the dividend whitelist.
/// Generic over T (asset-level management); the whitelisted coin type R stays a `token: TypeName`
/// property (data payload, not the filter dimension).
public struct DividendTokenUnwhitelisted<phantom T> has copy, drop {
    ledger: ID,
    token: std::type_name::TypeName,
}

// === Distribution (Issuer role, §8.5) ===

/// §8.1 Distribute: acc_per_share += amount × SCALE / total_supply; funds enter escrow.
/// - Issuer only (asserted via ComplianceRegistry);
/// - rejected while global pause is active (D7, §10);
/// - record date = on-chain timestamp of this transaction (Issuer controls the snapshot
///   moment by controlling when the transaction is submitted);
/// - first use of dividend asset type R auto-registers per-R state (§8.1);
/// - aborts with EZeroDistribution if amount is zero; aborts with
///   rights_ledger::EZeroTotalSupply if total supply is zero
///   (§11.2 fail loud — must not silently absorb funds).
public fun distribute<T, R>(
    registry: &ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    deny_list: &DenyList,
    payment: Coin<R>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    compliance_registry::assert_issuer(registry, ctx.sender());
    assert_not_paused<T>(deny_list, ctx);
    let gross_amount = payment.value();
    assert!(gross_amount > 0, EZeroDistribution);

    // DIV-M1: only coin types on the Guardian-curated whitelist may ever be distributed —
    // this kills the malicious-Issuer junk-spam vector and, with MAX_DIVIDEND_ASSETS, bounds
    // settle_all. Curation (Guardian) is separated from distribution (Issuer).
    assert!(
        rights_ledger::is_dividend_token_whitelisted<T>(ledger, type_name::with_defining_ids<R>()),
        EDividendTokenNotWhitelisted,
    );

    // First use of a given R: initialise index and empty escrow (§8.1)
    if (!rights_ledger::is_dividend_asset_registered<T, R>(ledger)) {
        rights_ledger::register_dividend_asset<T, R>(ledger);
    };

    // Snapshot denominator = total supply at distribution time (record date = this
    // transaction's on-chain moment, ADR-013)
    let total_supply = rights_ledger::total_supply(ledger);
    let acc_per_share = rights_ledger::add_distribution<T, R>(ledger, payment.into_balance());

    event::emit(DividendDistributed<T, R> {
        ledger: object::id(ledger),
        gross_amount,
        total_supply,
        acc_per_share,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Whitelist curation (Guardian role, DIV-M1) ===
//
// The Guardian curates which dividend coin types (R) may ever be distributed, separated from
// the Issuer who actually distributes. Together with rights_ledger::MAX_DIVIDEND_ASSETS this
// bounds settle_all (≤ 2·MAX rounds per transfer), the fix for the unbounded-dividend-assets
// transfer-DoS (DIV-M1): a malicious Issuer can no longer spam junk coin types into the
// settlement loop, and the number of distinct distributable types is capped.

/// DIV-M1 Guardian whitelists dividend coin type R: only after this may Issuer
/// distribute<T, R>. Guardian-gated (curation is separated from the Issuer's distribution).
/// Aborts if R is already whitelisted (rights_ledger::EDividendTokenAlreadyWhitelisted) or if
/// the whitelist is already at MAX_DIVIDEND_ASSETS (rights_ledger::EDividendAssetCapExceeded).
public fun whitelist_dividend_token<T, R>(
    registry: &ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    ctx: &TxContext,
) {
    compliance_registry::assert_guardian(registry, ctx.sender());
    let token = type_name::with_defining_ids<R>();
    rights_ledger::add_dividend_token<T>(ledger, token);
    event::emit(DividendTokenWhitelisted<T> { ledger: object::id(ledger), token });
}

/// DIV-M1 Guardian removes dividend coin type R from the whitelist: subsequent distribute<T, R>
/// aborts with EDividendTokenNotWhitelisted. Already-registered per-R settlement state and
/// escrow are untouched (holders keep claiming what was already distributed); only future
/// distributions of R are blocked. Guardian-gated. Aborts if R is not whitelisted
/// (rights_ledger::EDividendTokenNotWhitelisted).
public fun unwhitelist_dividend_token<T, R>(
    registry: &ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    ctx: &TxContext,
) {
    compliance_registry::assert_guardian(registry, ctx.sender());
    let token = type_name::with_defining_ids<R>();
    rights_ledger::remove_dividend_token<T>(ledger, token);
    event::emit(DividendTokenUnwhitelisted<T> { ledger: object::id(ledger), token });
}

// === Claiming (claim pattern, §8.2) ===

/// §8.2 Claim: settle pending → withdraw Coin<R> from escrow and transfer to sender.
/// Validation order (fail-closed): global pause (D7) → sender passes asset-level
/// Requirement (kyc::assert_eligible, typed error codes) → not in freeze table →
/// claimable amount > 0.
/// Eligibility and claiming are decoupled: expired/revoked KYC or a freeze-table entry
/// only blocks claiming; pending is retained and deferred — full amount claimable after
/// recovery (§8.2).
///
/// lint(self_transfer) suppression rationale: dividend attribution to sender is
/// inherent to the claim pattern (§8.2 — entitlement is recorded against a ledger
/// address; payout must go to that address). Transferring to sender is the correct
/// terminal state; returning Coin<R> would instead open an ambiguity surface where the
/// claimer could route someone else's dividend elsewhere. W99001 is a false positive here.
#[allow(lint(self_transfer))]
public fun claim<T, R>(
    registry: &ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    deny_list: &DenyList,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_not_paused<T>(deny_list, ctx);
    let claimer = ctx.sender();
    // §8.2 claim gate = asset-level Requirement + freeze table (accrual is not checked
    // here — it was settled piggyback on the ledger balance write)
    let requirement = compliance_registry::requirement(registry);
    kyc::assert_eligible(kyc, claimer, &requirement, clock);
    assert!(!compliance_registry::is_frozen(registry, claimer), EClaimerFrozen);

    // Settle → zero out pending → withdraw from escrow; atomically in one function
    // (§11.2 claim idempotency)
    let payout = rights_ledger::withdraw_pending<T, R>(ledger, claimer);
    let gross_amount = payout.value();
    assert!(gross_amount > 0, ENothingToClaim);
    // Migration to coin::send_funds into address balance (open-side Coin payment standard)
    // is deferred: test_scenario currently has no tooling to read/assert address-balance
    // state (accumulator credit events are discarded in unit tests), so migrating would
    // create a test blind spot around credit amount and recipient. Switch once the
    // framework adds test support. See technical-design.md §8.2 implementation note.
    transfer::public_transfer(coin::from_balance(payout, ctx), claimer);

    event::emit(DividendClaimed<T, R> {
        ledger: object::id(ledger),
        claimer,
        identity_id: kyc::identity_of(kyc, claimer),
        gross_amount,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// D3: sweep (unclaimed reclaim) removed per ruling — no reclaim mechanism in Phase 1;
// unclaimed dividends are held indefinitely (§8.2). rights_ledger::withdraw_escrow is
// a withdrawal primitive retained for the per-round accounting extension (separate work
// item); this module does not call it.

// === Views ===

/// §8.2 Current claimable amount for an address (settled pending + accrued-but-unsettled
/// computed against the current index). For frontend display; no KYC/freeze filter applied
/// — eligibility and claiming are decoupled (§8.2), so the entitled amount of a blocked
/// address continues to accrue and remains visible.
public fun claimable<T, R>(ledger: &RightsLedger<T>, addr: address): u64 {
    rights_ledger::claimable_of<T, R>(ledger, addr)
}

// === Internal ===

/// D7 / §10: global pause flag check (deny_list v2 current-epoch convention).
/// Note on deny_list v2 epoch semantics: a pause becomes visible under the
/// "current epoch" convention starting from the epoch after it is enabled —
/// consistent with the protocol-level effective time for Coin<T> transfer-side checks.
fun assert_not_paused<T>(deny_list: &DenyList, ctx: &TxContext) {
    assert!(
        !coin::deny_list_v2_is_global_pause_enabled_current_epoch<T>(deny_list, ctx),
        EGloballyPaused,
    );
}
