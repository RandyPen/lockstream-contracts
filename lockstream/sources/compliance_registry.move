/// §4 ComplianceRegistry<T>: one shared object per asset, encapsulating four caps and
/// exposing only role-gated functions externally (ADR-002 — bare possession of
/// TokenPolicyCap allows bypassing all rules via confirm_with_policy_cap; the compliance
/// guarantee is only as strong as the credit of whoever holds the cap).
///
/// Four caps (ADR-002 + ADR-014 coin_registry migration):
/// TreasuryCap / DenyCapV2 / TokenPolicyCap / MetadataCap.
/// No public function returns or lends out any cap (§11.1.2 boundary 1 / INV-6).
///
/// Roles (§4):
/// - Issuer: mint/burn, initiate IPO, initiate dividend distribution
/// - KycAdmin: maintain transfer eligibility parameters for this asset (Requirement, §5.3)
/// - Guardian: deny_list add/remove, global pause, freeze table maintenance,
///   force reissue (§6 / ADR-009), adapter witness authorization
///
/// Roles are managed by an internal ACL; initially granted to the deployer, supporting
/// multisig addresses (which entity holds each role is an operational decision [TBD], §4).
/// Role transfer follows a propose/accept two-step protocol: the current holder proposes
/// a recipient address → the recipient accepts to take effect; before accept, the current
/// holder may cancel or overwrite the proposal without losing their permissions
/// (a one-step mis-transfer = permanent loss of the role, fatal for all three roles, hence removed).
module lockstream::compliance_registry;

use std::string;
use std::type_name::{Self, TypeName};
use sui::clock::Clock;
use sui::coin::{Self, Coin, TreasuryCap, DenyCapV2};
use sui::coin_registry::{Self, MetadataCap, Currency};
use sui::deny_list::DenyList;
use sui::event;
use sui::table::{Self, Table};
use sui::token::{Self, Token, TokenPolicyCap};
use sui::vec_map::{Self, VecMap};
use lockstream::kyc::{Self, KycRegistry, Requirement};
use lockstream::rights_ledger::{Self, RightsLedger};

// === Error codes (2000 range, §4) ===

/// Caller is not the Issuer role
const ENotIssuer: u64 = 2000;
/// Caller is not the KycAdmin role
const ENotKycAdmin: u64 = 2001;
/// Caller is not the Guardian role
const ENotGuardian: u64 = 2002;
/// Address is already in the freeze table
const EAlreadyFrozen: u64 = 2003;
/// Address is not in the freeze table
const ENotFrozen: u64 = 2004;
/// (2005 retired: allow/deny overrides are idempotent insert-or-update, no abort-on-dup)
/// Adapter witness is not authorized. The to_coin gate that aborts with this code now lives in
/// rules::verify_to_coin (combining the per-asset override with the global official-adapter
/// default); the slot is retained here so the error number stays reserved/stable.
#[allow(unused_const)]
const EAdapterNotAuthorized: u64 = 2006;
/// [retired 2026-06-15] asset mode removed — all assets are custodial mappings (ADR-010).
/// Slot reserved so the error number stays stable.
#[allow(unused_const)]
const EInvalidMode: u64 = 2007;
/// Recipient of mint / force_reissue is in the freeze table (§4: the register records only eligible holders)
const ERecipientFrozen: u64 = 2008;
/// No pending transfer nomination for this role (on accept / cancel)
const ENoPendingTransfer: u64 = 2009;
/// Caller is not the nominated recipient for this role
const ENotPendingHolder: u64 = 2010;
/// §10 Global pause is active (all mint / burn rejected; all flows frozen)
const EGloballyPaused: u64 = 2011;
/// force_reissue: old address and new address are identical (reissue must be a genuine migration)
const EReissueSameAddress: u64 = 2012;
/// approve_reissue / cancel_reissue_proposal: no pending force-reissue proposal exists
const ENoPendingReissue: u64 = 2013;
/// approve_reissue: re-stated (old_addr, new_addr) do not match the pending proposal (dual-control mismatch)
const EReissueParamMismatch: u64 = 2014;
/// cancel_reissue_proposal: caller is neither the Issuer nor the Guardian
const ENotIssuerOrGuardian: u64 = 2015;
/// mint / offering lot_size: amount is not a whole number of shares (not a multiple of
/// 10^decimals). Securities tokens are indivisible — fractional shares (e.g. 0.2) are rejected.
const EFractionalShares: u64 = 2016;
/// create: decimals exceeds the supported range (0..=18); 10^decimals must fit in u64 for the
/// whole-share modulo check.
const EDecimalsTooLarge: u64 = 2017;
/// [retired 2026-06-15] all assets are custodial mappings, so redeem no longer mode-gates.
/// Slot reserved so the error number stays stable.
#[allow(unused_const)]
const ENotCustodial: u64 = 2018;
/// redeem: the redeeming holder is in the freeze table (ADR-009); exit is blocked while frozen.
const ERedeemerFrozen: u64 = 2019;
/// to_coin: the asset's direct Token→Coin conversion is not enabled (§3 opt-in). By default
/// the to_coin action is closed to ordinary holders (only official adapters may unwrap); the
/// Guardian must explicitly enable the direct path per asset before holders can self-unwrap.
const EDirectToCoinDisabled: u64 = 2020;
/// to_coin: the converting holder is in the freeze table (§5.5 / ADR-009); exit is blocked while frozen.
const EConverterFrozen: u64 = 2021;
/// to_coin: amount exceeds transferable balance = ledger balance − locked amount (§7.4); locked
/// balance must not escape the rights form via a direct unwrap.
const EConverterExceedsTransferable: u64 = 2022;

// === Role identifiers (used in RoleTransferred events) ===

const ROLE_ISSUER: u8 = 0;
const ROLE_KYC_ADMIN: u8 = 1;
const ROLE_GUARDIAN: u8 = 2;

// === Object model ===

/// §4 Per-asset compliance hub: once the four caps are injected, the issuer no longer holds any cap directly.
public struct ComplianceRegistry<phantom T> has key {
    id: UID,
    /// §4-1 mint/burn authority (includes token::mint / confirm_with_treasury_cap)
    treasury_cap: TreasuryCap<T>,
    /// §4-1 deny_list / global pause authority (applies only to Coin<T> form; §3 two-layer complementary design)
    deny_cap: DenyCapV2<T>,
    /// §4-2 policy management authority (attach/detach rules; never lent out, ADR-002)
    policy_cap: TokenPolicyCap<T>,
    /// ADR-014 coin_registry metadata management authority (Currency<T> is held by the framework)
    metadata_cap: MetadataCap<T>,
    /// Token decimals (mirrors the Currency<T> metadata). Used to enforce the whole-share
    /// invariant: one share = 10^decimals base units; mint / offering lot_size must be a
    /// multiple of this (securities tokens are indivisible — no fractional shares).
    decimals: u8,
    /// §4 role ACL
    issuer: address,
    kyc_admin: address,
    guardian: address,
    /// §4 Pending recipient addresses for the two-step role transfer protocol
    /// (written on propose / redeemed on accept / current holder may cancel; None = no pending nomination)
    pending_issuer: Option<address>,
    pending_kyc_admin: Option<address>,
    pending_guardian: Option<address>,
    /// §6 / ADR-009 Pending dual-control force-reissue proposal (Guardian proposes → Issuer
    /// approves); single pending at a time, latest overwrites; None = no pending proposal.
    pending_reissue: Option<PendingReissue>,
    /// §5.3 Asset-level transfer eligibility parameters (shared by transfer/from_coin rule and dividend claim)
    requirement: Requirement,
    /// §5.5 / ADR-009 Freeze table: all operations on this asset are rejected by rules and adapters for any address in the table
    frozen: Table<address, bool>,
    /// §7.4 Lockup table: address → tranches (unlock_at, amount); unlock amount is computed on-the-fly from Clock,
    /// no transaction required
    lockups: Table<address, vector<LockupTranche>>,
    /// §3 Per-asset adapter override table for the to_coin gate. Maps an adapter witness
    /// TypeName → explicit decision: `true` = allowed for this asset, `false` = denied for this
    /// asset. An adapter absent from this map follows the global default (the official-adapter
    /// set in regulated_registry, consulted by rules::verify_to_coin). Overrides win over the
    /// global default; allow/deny are idempotent insert-or-update (no reset — revoke = deny).
    adapter_overrides: VecMap<TypeName, bool>,
    /// §3 Direct Token→Coin opt-in switch. When false (the default), the to_coin action is closed
    /// to ordinary holders — only authorized adapters may unwrap (rules::verify_to_coin). When the
    /// Guardian flips this true, any KYC-eligible, unfrozen holder may self-unwrap their Token<T>
    /// into a bare Coin<T> via `to_coin` (still gated by Requirement + freeze + lockup). Defaults
    /// to false so existing assets keep the "rights form only leaves via official adapters" stance.
    direct_to_coin_enabled: bool,
}

/// §7.4 Lockup tranche.
public struct LockupTranche has copy, drop, store {
    unlock_at: u64,
    amount: u64,
}

/// §6 / ADR-009 Pending dual-control force-reissue (Guardian proposes → Issuer approves). `proposed_at`
/// is reserved for a future timelock (currently unused). Single pending at a time.
public struct PendingReissue has store, drop {
    old_addr: address,
    new_addr: address,
    proposer: address,
    proposed_at: u64,
}

// === Events ===

// Asset-level management events below are generic over T so indexers can filter by
// MoveEventType<...::Event<T>> per asset (Sui supports MoveEventType filtering with generic
// type arguments). Any adapter TypeName carried by these events stays a property field — the
// adapter is data payload, not the per-asset filter dimension.

/// §4 Role transfer nomination (step 1 of two-step protocol; emitted again on overwrite propose — latest takes effect)
public struct RoleTransferProposed<phantom T> has copy, drop {
    registry: ID,
    role: u8,
    current_holder: address,
    proposed_holder: address,
    timestamp_ms: u64,
}

/// §4 Role transfer nomination cancelled (current holder withdraws before accept)
public struct RoleTransferCancelled<phantom T> has copy, drop {
    registry: ID,
    role: u8,
    current_holder: address,
    cancelled_holder: address,
    timestamp_ms: u64,
}

/// §4 Role transfer takes effect (step 2 of two-step protocol: nominated address accepts;
/// role: 0 Issuer / 1 KycAdmin / 2 Guardian)
public struct RoleTransferred<phantom T> has copy, drop {
    registry: ID,
    role: u8,
    old_holder: address,
    new_holder: address,
    timestamp_ms: u64,
}

/// §4 Issuer minted tokens (§8.4 reporting data: identity_id + gross amount + timestamp)
public struct TokensMinted<phantom T> has copy, drop {
    registry: ID,
    recipient: address,
    recipient_identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// §4 Issuer burned tokens
public struct TokensBurned<phantom T> has copy, drop {
    registry: ID,
    from: address,
    from_identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// ADR-017 Holder redeemed a depositary-receipt token for the underlying real-world share
/// (MODE_CUSTODIAL). The phantom `T` identifies the asset; off-chain custody delivers the real
/// share against this on-chain record plus the redeemer's signed documents.
public struct TokensRedeemed<phantom T> has copy, drop {
    registry: ID,
    redeemer: address,
    redeemer_identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// ADR-009 Address frozen
public struct AddressFrozen<phantom T> has copy, drop {
    registry: ID,
    addr: address,
    timestamp_ms: u64,
}

/// ADR-009 Address unfrozen
public struct AddressUnfrozen<phantom T> has copy, drop {
    registry: ID,
    addr: address,
    timestamp_ms: u64,
}

/// §10 deny_list addition (send-side ban takes effect immediately; receive-side ban takes effect next epoch)
public struct DenyListAdded<phantom T> has copy, drop {
    registry: ID,
    addr: address,
    timestamp_ms: u64,
}

/// §10 deny_list removal
public struct DenyListRemoved<phantom T> has copy, drop {
    registry: ID,
    addr: address,
    timestamp_ms: u64,
}

/// §10 Global pause enabled
public struct GlobalPauseEnabled<phantom T> has copy, drop {
    registry: ID,
    timestamp_ms: u64,
}

/// §10 Global pause disabled
public struct GlobalPauseDisabled<phantom T> has copy, drop {
    registry: ID,
    timestamp_ms: u64,
}

/// §6 / ADR-009 Force reissue (compulsory disposition / remediation; economically equivalent to forced transfer;
/// §8.4 reporting data: both-side identity + gross amount + timestamp)
public struct ForceReissued<phantom T> has copy, drop {
    registry: ID,
    old_addr: address,
    old_identity_id: vector<u8>,
    new_addr: address,
    new_identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// §6 / ADR-009 Step 1 — Guardian proposed a force-reissue (dual-control: awaits Issuer approval)
public struct ReissueProposed<phantom T> has copy, drop {
    registry: ID,
    old_addr: address,
    new_addr: address,
    proposer: address,
    timestamp_ms: u64,
}

/// §6 / ADR-009 Step 1b — pending force-reissue proposal cancelled/vetoed (by Issuer or Guardian)
public struct ReissueCancelled<phantom T> has copy, drop {
    registry: ID,
    old_addr: address,
    new_addr: address,
    timestamp_ms: u64,
}

/// §3 Per-asset adapter override set to "allowed" (Guardian re-enabled a denied default, or
/// added a non-default adapter for this asset).
/// adapter TypeName is data payload (not the per-asset filter dimension), kept as a property.
public struct AdapterAllowed<phantom T> has copy, drop {
    registry: ID,
    adapter: TypeName,
    timestamp_ms: u64,
}

/// §3 Per-asset adapter override set to "denied" (Guardian opted this asset out of a default,
/// or revoked a previously allowed adapter).
/// adapter TypeName is data payload (not the per-asset filter dimension), kept as a property.
public struct AdapterDenied<phantom T> has copy, drop {
    registry: ID,
    adapter: TypeName,
    timestamp_ms: u64,
}

/// §3 Direct Token→Coin conversion enabled for this asset (Guardian opted holders into the
/// adapter-free unwrap path). On-chain events carry checkpoint timestamps; no separate field.
public struct DirectToCoinEnabled<phantom T> has copy, drop {
    registry: ID,
}

/// §3 Direct Token→Coin conversion disabled for this asset (Guardian closed the adapter-free
/// unwrap path; only authorized adapters may unwrap again).
public struct DirectToCoinDisabled<phantom T> has copy, drop {
    registry: ID,
}

/// §3 A holder self-unwrapped Token<T> → Coin<T> through the direct path (§8.4 reporting data:
/// identity_id + gross amount). Distinct from rules::TokenUnwrapped (which carries the adapter
/// TypeName) — this conversion is performed by the holder directly, with no adapter.
public struct TokenConvertedToCoin<phantom T> has copy, drop {
    registry: ID,
    addr: address,
    identity_id: vector<u8>,
    amount: u64,
}

// === Creation (issuance template only, §4 flow step 3) ===

/// §4-3 Inject four caps and share the object; all three roles initially granted to `deployer`. Returns the object ID.
/// `direct_to_coin_enabled` sets the initial §3 direct Token→Coin switch — pass `false` for the
/// default adapter-only unwrap stance, or `true` to open holder self-unwrap from creation. The
/// Guardian can flip it later via enable_direct_to_coin / disable_direct_to_coin.
public(package) fun create<T>(
    treasury_cap: TreasuryCap<T>,
    deny_cap: DenyCapV2<T>,
    policy_cap: TokenPolicyCap<T>,
    metadata_cap: MetadataCap<T>,
    decimals: u8,
    requirement: Requirement,
    direct_to_coin_enabled: bool,
    deployer: address,
    ctx: &mut TxContext,
): ID {
    assert!(decimals <= 18, EDecimalsTooLarge);
    let registry = ComplianceRegistry<T> {
        id: object::new(ctx),
        treasury_cap,
        deny_cap,
        policy_cap,
        metadata_cap,
        decimals,
        issuer: deployer,
        kyc_admin: deployer,
        guardian: deployer,
        pending_issuer: option::none(),
        pending_kyc_admin: option::none(),
        pending_guardian: option::none(),
        pending_reissue: option::none(),
        requirement,
        frozen: table::new(ctx),
        lockups: table::new(ctx),
        adapter_overrides: vec_map::empty(),
        direct_to_coin_enabled,
    };
    let registry_id = object::id(&registry);
    transfer::share_object(registry);
    registry_id
}

// === Role management (§4, propose/accept two-step protocol) ===
//
// One-step transfer has been removed: a mis-transfer address would permanently revoke
// any of the three roles (Issuer loses supply management, KycAdmin loses eligibility
// maintenance, Guardian loses remediation and circuit-breaker — all unrecoverable).
// Under the two-step protocol, a transfer only takes effect after the recipient accepts;
// before accept, the current holder's permissions are unchanged and they may cancel
// (cancel_*_proposal) or overwrite the proposal (latest nomination takes precedence).

/// §4 Nominate a recipient address for the Issuer role (current Issuer only; overwriting —
/// a subsequent propose replaces the previous nomination).
public fun propose_issuer_role<T>(
    registry: &mut ComplianceRegistry<T>,
    new_holder: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_issuer(registry, ctx.sender());
    registry.pending_issuer = option::some(new_holder);
    emit_role_proposed(registry, ROLE_ISSUER, registry.issuer, new_holder, clock);
}

/// §4 Cancel Issuer role transfer nomination (current Issuer only; aborts if no pending nomination).
public fun cancel_issuer_role_proposal<T>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_issuer(registry, ctx.sender());
    assert!(registry.pending_issuer.is_some(), ENoPendingTransfer);
    let cancelled_holder = registry.pending_issuer.extract();
    emit_role_cancelled(registry, ROLE_ISSUER, registry.issuer, cancelled_holder, clock);
}

/// §4 Accept the Issuer role (nominated address only; clears the nomination on taking effect).
public fun accept_issuer_role<T>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(registry.pending_issuer.is_some(), ENoPendingTransfer);
    assert!(registry.pending_issuer.contains(&ctx.sender()), ENotPendingHolder);
    let old_holder = registry.issuer;
    registry.issuer = registry.pending_issuer.extract();
    emit_role_transferred(registry, ROLE_ISSUER, old_holder, registry.issuer, clock);
}

/// §4 Nominate a recipient address for the KycAdmin role (current KycAdmin only; overwriting).
public fun propose_kyc_admin_role<T>(
    registry: &mut ComplianceRegistry<T>,
    new_holder: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_kyc_admin(registry, ctx.sender());
    registry.pending_kyc_admin = option::some(new_holder);
    emit_role_proposed(registry, ROLE_KYC_ADMIN, registry.kyc_admin, new_holder, clock);
}

/// §4 Cancel KycAdmin role transfer nomination (current KycAdmin only; aborts if no pending nomination).
public fun cancel_kyc_admin_role_proposal<T>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_kyc_admin(registry, ctx.sender());
    assert!(registry.pending_kyc_admin.is_some(), ENoPendingTransfer);
    let cancelled_holder = registry.pending_kyc_admin.extract();
    emit_role_cancelled(registry, ROLE_KYC_ADMIN, registry.kyc_admin, cancelled_holder, clock);
}

/// §4 Accept the KycAdmin role (nominated address only; clears the nomination on taking effect).
public fun accept_kyc_admin_role<T>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(registry.pending_kyc_admin.is_some(), ENoPendingTransfer);
    assert!(registry.pending_kyc_admin.contains(&ctx.sender()), ENotPendingHolder);
    let old_holder = registry.kyc_admin;
    registry.kyc_admin = registry.pending_kyc_admin.extract();
    emit_role_transferred(registry, ROLE_KYC_ADMIN, old_holder, registry.kyc_admin, clock);
}

/// §4 Nominate a recipient address for the Guardian role (current Guardian only; overwriting).
public fun propose_guardian_role<T>(
    registry: &mut ComplianceRegistry<T>,
    new_holder: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    registry.pending_guardian = option::some(new_holder);
    emit_role_proposed(registry, ROLE_GUARDIAN, registry.guardian, new_holder, clock);
}

/// §4 Cancel Guardian role transfer nomination (current Guardian only; aborts if no pending nomination).
public fun cancel_guardian_role_proposal<T>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    assert!(registry.pending_guardian.is_some(), ENoPendingTransfer);
    let cancelled_holder = registry.pending_guardian.extract();
    emit_role_cancelled(registry, ROLE_GUARDIAN, registry.guardian, cancelled_holder, clock);
}

/// §4 Accept the Guardian role (nominated address only; clears the nomination on taking effect).
public fun accept_guardian_role<T>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(registry.pending_guardian.is_some(), ENoPendingTransfer);
    assert!(registry.pending_guardian.contains(&ctx.sender()), ENotPendingHolder);
    let old_holder = registry.guardian;
    registry.guardian = registry.pending_guardian.extract();
    emit_role_transferred(registry, ROLE_GUARDIAN, old_holder, registry.guardian, clock);
}

fun emit_role_proposed<T>(
    registry: &ComplianceRegistry<T>,
    role: u8,
    current_holder: address,
    proposed_holder: address,
    clock: &Clock,
) {
    event::emit(RoleTransferProposed<T> {
        registry: object::id(registry),
        role,
        current_holder,
        proposed_holder,
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun emit_role_cancelled<T>(
    registry: &ComplianceRegistry<T>,
    role: u8,
    current_holder: address,
    cancelled_holder: address,
    clock: &Clock,
) {
    event::emit(RoleTransferCancelled<T> {
        registry: object::id(registry),
        role,
        current_holder,
        cancelled_holder,
        timestamp_ms: clock.timestamp_ms(),
    });
}

fun emit_role_transferred<T>(
    registry: &ComplianceRegistry<T>,
    role: u8,
    old_holder: address,
    new_holder: address,
    clock: &Clock,
) {
    event::emit(RoleTransferred<T> {
        registry: object::id(registry),
        role,
        old_holder,
        new_holder,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §4 Role assertion: caller must be the Issuer (reused by IPO / dividend modules).
public fun assert_issuer<T>(registry: &ComplianceRegistry<T>, addr: address) {
    assert!(registry.issuer == addr, ENotIssuer);
}

/// §4 Role assertion: caller must be the KycAdmin.
public fun assert_kyc_admin<T>(registry: &ComplianceRegistry<T>, addr: address) {
    assert!(registry.kyc_admin == addr, ENotKycAdmin);
}

/// §4 Role assertion: caller must be the Guardian.
public fun assert_guardian<T>(registry: &ComplianceRegistry<T>, addr: address) {
    assert!(registry.guardian == addr, ENotGuardian);
}

// === Issuer: supply management (§4) ===

/// §4 Issuer mints tokens: token::mint → transfer to recipient (confirm_with_treasury_cap)
/// → atomically write to RightsLedger (includes dividend settlement hook, ADR-008/013).
/// recipient must pass the asset-level Requirement check and must not be in the freeze table;
/// global pause freezes all flows (D7/§10 — Token mint is not auto-intercepted by the framework; checked explicitly).
public fun mint<T>(
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    deny_list: &DenyList,
    amount: u64,
    recipient: address,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_issuer(registry, ctx.sender());
    assert_not_paused<T>(deny_list, ctx);
    assert!(!registry.frozen.contains(recipient), ERecipientFrozen);
    // Securities tokens are indivisible — only whole shares may be minted.
    assert!(amount % pow10(registry.decimals) == 0, EFractionalShares);
    kyc::assert_eligible(kyc, recipient, &registry.requirement, clock);

    mint_and_record(registry, ledger, amount, recipient, ctx);

    event::emit(TokensMinted<T> {
        registry: object::id(registry),
        recipient,
        recipient_identity_id: kyc::identity_of(kyc, recipient),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §4 Issuer burns tokens: token::burn + ledger debit (includes dividend settlement hook).
/// Global pause freezes all flows (D7/§10, same semantics as mint).
public fun burn<T>(
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    deny_list: &DenyList,
    token: Token<T>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let sender = ctx.sender();
    assert_issuer(registry, sender);
    assert_not_paused<T>(deny_list, ctx);
    let amount = token.value();
    // Ledger debit first (insufficient balance aborts; object-layer destruction never precedes the ledger)
    rights_ledger::debit(ledger, sender, amount);
    token::burn(&mut registry.treasury_cap, token);

    event::emit(TokensBurned<T> {
        registry: object::id(registry),
        from: sender,
        from_identity_id: kyc::identity_of(kyc, sender),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// ADR-017 Holder redeems a depositary-receipt token for the underlying real-world share
/// (MODE_CUSTODIAL only). Unlike `burn` (Issuer-only supply retirement, no off-chain counterpart),
/// `redeem` is callable by any holder: it destroys the caller's own `Token<T>`, debits the ledger,
/// and emits `TokensRedeemed<T>` so off-chain custody delivers the real share against this record
/// plus the redeemer's signed documents. Mechanically burn + ledger debit; semantically an exit.
/// Guards: not globally paused; redeemer passes the asset-level Requirement (valid
/// KYC SBT, fail-closed); redeemer not frozen; whole-share amount (a receipt maps 1:1 to an
/// indivisible real share). (All assets are custodial mappings, so no mode gate.)
public fun redeem<T>(
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    deny_list: &DenyList,
    token: Token<T>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let sender = ctx.sender();
    assert_not_paused<T>(deny_list, ctx);
    kyc::assert_eligible(kyc, sender, &registry.requirement, clock);
    assert!(!registry.frozen.contains(sender), ERedeemerFrozen);
    let amount = token.value();
    // Whole-share: a depositary receipt maps 1:1 to an indivisible real-world share.
    assert!(amount % pow10(registry.decimals) == 0, EFractionalShares);
    // Ledger debit first (insufficient balance aborts; object-layer destruction never precedes the ledger)
    rights_ledger::debit(ledger, sender, amount);
    token::burn(&mut registry.treasury_cap, token);

    event::emit(TokensRedeemed<T> {
        registry: object::id(registry),
        redeemer: sender,
        redeemer_identity_id: kyc::identity_of(kyc, sender),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// Mint primitive for intra-package flows (IPO claim, §7.3-3): skips the Issuer role assertion —
/// eligibility checks (issuance-level Requirement, KYC re-verification) are the caller flow's responsibility;
/// still enforces that the recipient is not in the freeze table, and atomically writes the ledger.
/// Reporting events are emitted by the caller flow (AllocationClaimed, etc.).
public(package) fun mint_internal<T>(
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    amount: u64,
    recipient: address,
    ctx: &mut TxContext,
) {
    assert!(!registry.frozen.contains(recipient), ERecipientFrozen);
    mint_and_record(registry, ledger, amount, recipient, ctx);
}

/// Common mint kernel: mint Token → deliver to recipient via confirm_with_treasury_cap
/// → credit the ledger (ADR-008; ledger writes internally carry the dividend settlement hook).
fun mint_and_record<T>(
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    amount: u64,
    recipient: address,
    ctx: &mut TxContext,
) {
    let minted = token::mint(&mut registry.treasury_cap, amount, ctx);
    let request = token::transfer(minted, recipient, ctx);
    token::confirm_with_treasury_cap(&mut registry.treasury_cap, request, ctx);
    rights_ledger::credit(ledger, recipient, amount);
}

// === KycAdmin: asset-level eligibility parameters (§4 / §5.3) ===

/// §4 KycAdmin updates the asset-level Requirement (shared eligibility parameters for
/// transfer/from_coin rule and dividend claim).
public fun set_requirement<T>(
    registry: &mut ComplianceRegistry<T>,
    requirement: Requirement,
    ctx: &TxContext,
) {
    assert_kyc_admin(registry, ctx.sender());
    registry.requirement = requirement;
}

// === Issuer: coin metadata / branding (ADR-014 coin_registry) ===
//
// The asset's MetadataCap<T> is held inside this ComplianceRegistry (injected at
// create_asset), so the framework's coin_registry::set_* setters — which require
// `&MetadataCap<T>` — can only be reached through these wrappers. Branding is the
// Issuer's concern (not a compliance parameter), so they are Issuer-gated.
//
// `currency` is the asset's `0x2::coin_registry::Currency<T>` metadata object. For
// an OTW coin, finalize() leaves it owned by the CoinRegistry (0xc, pending); call
// `coin_registry::finalize_registration<T>` once to move it to a shared object,
// after which these can be driven from a PTB with the shared Currency<T>.

/// Issuer updates the coin icon URL (e.g. a hosted PNG/SVG or a data: URI).
public fun set_icon<T>(
    registry: &ComplianceRegistry<T>,
    currency: &mut Currency<T>,
    icon_url: vector<u8>,
    ctx: &TxContext,
) {
    assert_issuer(registry, ctx.sender());
    coin_registry::set_icon_url(currency, &registry.metadata_cap, string::utf8(icon_url));
}

/// Issuer updates the coin display name.
public fun set_name<T>(
    registry: &ComplianceRegistry<T>,
    currency: &mut Currency<T>,
    name: vector<u8>,
    ctx: &TxContext,
) {
    assert_issuer(registry, ctx.sender());
    coin_registry::set_name(currency, &registry.metadata_cap, string::utf8(name));
}

/// Issuer updates the coin description.
public fun set_description<T>(
    registry: &ComplianceRegistry<T>,
    currency: &mut Currency<T>,
    description: vector<u8>,
    ctx: &TxContext,
) {
    assert_issuer(registry, ctx.sender());
    coin_registry::set_description(currency, &registry.metadata_cap, string::utf8(description));
}

// === Guardian: freeze table (§5.5 / ADR-009 step 1) ===

/// ADR-009-1 Freeze: once an address is in the freeze table, the policy rule and adapters
/// reject all operations on this asset for that address (pending dividends continue to accumulate;
/// claiming is blocked, §8.2).
public fun freeze_address<T>(
    registry: &mut ComplianceRegistry<T>,
    addr: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    assert!(!registry.frozen.contains(addr), EAlreadyFrozen);
    registry.frozen.add(addr, true);
    event::emit(AddressFrozen<T> {
        registry: object::id(registry),
        addr,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// ADR-009 Unfreeze address.
public fun unfreeze_address<T>(
    registry: &mut ComplianceRegistry<T>,
    addr: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    assert!(registry.frozen.contains(addr), ENotFrozen);
    registry.frozen.remove(addr);
    event::emit(AddressUnfrozen<T> {
        registry: object::id(registry),
        addr,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Guardian: deny_list operations (§10, last-resort defense, applies to Coin<T> only) ===

/// §10 Add to deny_list (sanctions / court order response; send-side ban takes effect immediately;
/// receive-side ban takes effect next epoch).
public fun deny_list_add<T>(
    registry: &mut ComplianceRegistry<T>,
    deny_list: &mut DenyList,
    addr: address,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_guardian(registry, ctx.sender());
    coin::deny_list_v2_add<T>(deny_list, &mut registry.deny_cap, addr, ctx);
    event::emit(DenyListAdded<T> {
        registry: object::id(registry),
        addr,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §10 Remove from deny_list.
public fun deny_list_remove<T>(
    registry: &mut ComplianceRegistry<T>,
    deny_list: &mut DenyList,
    addr: address,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_guardian(registry, ctx.sender());
    coin::deny_list_v2_remove<T>(deny_list, &mut registry.deny_cap, addr, ctx);
    event::emit(DenyListRemoved<T> {
        registry: object::id(registry),
        addr,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §10 Enable global pause (incident response / regulatory requirement; asset created with allow_global_pause = true).
/// IPO / dividend flows check this pause flag to freeze all flows (§7.3 / §7.6).
public fun enable_global_pause<T>(
    registry: &mut ComplianceRegistry<T>,
    deny_list: &mut DenyList,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_guardian(registry, ctx.sender());
    coin::deny_list_v2_enable_global_pause<T>(deny_list, &mut registry.deny_cap, ctx);
    event::emit(GlobalPauseEnabled<T> {
        registry: object::id(registry),
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §10 Disable global pause.
public fun disable_global_pause<T>(
    registry: &mut ComplianceRegistry<T>,
    deny_list: &mut DenyList,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_guardian(registry, ctx.sender());
    coin::deny_list_v2_disable_global_pause<T>(deny_list, &mut registry.deny_cap, ctx);
    event::emit(GlobalPauseDisabled<T> {
        registry: object::id(registry),
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Guardian + Issuer: compulsory disposition and remediation (§6 / ADR-009 steps 2-3, dual-control) ===
//
// Force reissue is the most powerful compliance primitive (economically a forced transfer of
// any holder's balance). To enforce separation of duties it is split into a two-phase
// Issuer + Guardian dual-control flow: the Guardian *proposes* a reissue → the Issuer *approves*
// and executes. Both roles must consciously authorize the exact same (old_addr, new_addr) pair;
// neither role can seize a balance alone. Either role may cancel/veto a pending proposal.
// A single proposal is pending at a time (latest overwrites). No timelock is enforced yet — the
// PendingReissue.proposed_at field is reserved for a future timelock.

/// §6 / ADR-009 Step 1 — Guardian proposes a force-reissue (compliance-initiated seizure / lost-key
/// remediation / court order). Overwrites any existing pending proposal (latest takes precedence).
/// Does NOT execute: the Issuer must subsequently approve_reissue with the identical (old_addr, new_addr).
/// old_addr == new_addr is rejected (EReissueSameAddress — an in-place "reissue" has no disposition semantics).
public fun propose_reissue<T>(
    registry: &mut ComplianceRegistry<T>,
    old_addr: address,
    new_addr: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    assert!(old_addr != new_addr, EReissueSameAddress);
    registry.pending_reissue = option::some(PendingReissue {
        old_addr,
        new_addr,
        proposer: ctx.sender(),
        proposed_at: clock.timestamp_ms(),
    });
    event::emit(ReissueProposed<T> {
        registry: object::id(registry),
        old_addr,
        new_addr,
        proposer: ctx.sender(),
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §6 / ADR-009 Step 1b — either the Issuer or the Guardian may cancel/veto the pending proposal
/// (dual-control: each side retains an independent veto before execution). Clears the pending slot.
public fun cancel_reissue_proposal<T>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    let s = ctx.sender();
    assert!(s == registry.issuer || s == registry.guardian, ENotIssuerOrGuardian);
    assert!(registry.pending_reissue.is_some(), ENoPendingReissue);
    let PendingReissue { old_addr, new_addr, .. } = registry.pending_reissue.extract();
    event::emit(ReissueCancelled<T> {
        registry: object::id(registry),
        old_addr,
        new_addr,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §6 / ADR-009 Step 2 — Issuer approves & executes the pending force-reissue. The Issuer must
/// re-state (old_addr, new_addr); they must EXACTLY match the pending proposal (dual-control: both
/// roles consciously authorize the same action). The pending slot is cleared BEFORE executing
/// (no re-entrancy / double-execution of a single proposal). Execution semantics are identical to
/// the former single-call force_reissue (NO pause gate — remediation must work during a pause):
/// 1. Settle all pending dividends for the old address and migrate them to the new address in the ledger (§8.2 coupling);
/// 2. Nullify the old address's balance in the ledger (counted as retired);
/// 3. Treasury mints an equivalent amount of Tokens for the new address and credits the ledger (INV-11: nullified amount = reissued amount);
/// 4. Lockup tranches migrate with the balance (§5.4 / §6; lockups must not escape through the remediation flow).
/// Old Token objects become dead objects with no rights; user-owned objects are never touched.
/// The reissue recipient must pass the asset-level Requirement and must not be in the freeze table (the register records only eligible holders).
/// If old_addr has already been unbound via kyc::unbind (entry deleted), old_identity_id in the event is left empty —
/// the core of remediation is migrating the ledger balance; identity is only event metadata, and its absence
/// must not abort and fail the remediation transaction (documented intentional behavior; see try_identity_of comment in the function body).
public fun approve_reissue<T>(
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    old_addr: address,
    new_addr: address,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert_issuer(registry, ctx.sender());
    assert!(registry.pending_reissue.is_some(), ENoPendingReissue);
    // Dual-control param match: the Issuer's re-stated pair must equal the Guardian's proposal.
    // Read the addresses out under a scoped borrow, then drop the borrow before extract().
    {
        let p = registry.pending_reissue.borrow();
        assert!(p.old_addr == old_addr && p.new_addr == new_addr, EReissueParamMismatch);
    };
    // Clear the pending slot BEFORE executing (single proposal consumed exactly once).
    let PendingReissue { .. } = registry.pending_reissue.extract();

    // === Execution: identical to the former force_reissue body (NO assert_not_paused) ===
    assert!(old_addr != new_addr, EReissueSameAddress);
    assert!(!registry.frozen.contains(new_addr), ERecipientFrozen);
    kyc::assert_eligible(kyc, new_addr, &registry.requirement, clock);

    // 1. Unclaimed pending dividends follow the ledger (rights_ledger internally settles the old address first)
    rights_ledger::move_all_pending(ledger, old_addr, new_addr);
    // 2. Nullify: zero out the balance, reduce total_supply, count as retired
    let amount = rights_ledger::nullify(ledger, old_addr);
    // 3. Reissue: Treasury mints equivalent Tokens for the new address and credits the ledger (nullified amount = reissued amount, INV-11)
    if (amount > 0) {
        let minted = token::mint(&mut registry.treasury_cap, amount, ctx);
        let request = token::transfer(minted, new_addr, ctx);
        token::confirm_with_treasury_cap(&mut registry.treasury_cap, request, ctx);
        rights_ledger::reissue(ledger, new_addr, amount);
    };
    // 4. Migrate lockup tranches (§7.4 table entries merged wholesale into the new address)
    if (registry.lockups.contains(old_addr)) {
        let tranches = registry.lockups.remove(old_addr);
        if (registry.lockups.contains(new_addr)) {
            registry.lockups.borrow_mut(new_addr).append(tranches);
        } else {
            registry.lockups.add(new_addr, tranches);
        };
    };

    // old_addr may have been unbound via kyc::unbind (entry deleted) — the core of remediation
    // is migrating the ledger balance; identity_id is only event metadata. Using try_identity_of:
    // if absent, the event carries an empty identity_id rather than aborting the entire remediation
    // transaction (documented intentional behavior, not a silent fallback: the ledger balance migration
    // is already complete, and missing event metadata does not impair the remediation semantics).
    // new_addr passed assert_eligible so it must have an entry and can still be fetched directly.
    let old_identity_id = kyc::try_identity_of(kyc, old_addr).destroy_with_default(b"");
    event::emit(ForceReissued<T> {
        registry: object::id(registry),
        old_addr,
        old_identity_id,
        new_addr,
        new_identity_id: kyc::identity_of(kyc, new_addr),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Guardian: per-asset adapter overrides (§3 to_coin gate, allow/deny) ===
//
// The to_coin gate (rules::verify_to_coin) admits an adapter when it is either an official
// adapter (the global default set in regulated_registry) or explicitly allowed for this asset.
// These two entry points write the per-asset override table: allow re-enables a denied default
// (or adds a non-default adapter) for this asset; deny opts this asset out of a default (or
// revokes a previously allowed adapter). There is deliberately no reset — once a Guardian sets
// an explicit override it persists (more predictable; revoke = deny). Both are idempotent
// insert-or-update (no abort-on-dup). Assigning the authority to the Guardian is a skeleton-level
// choice; the design document does not specify the role [TBD].

/// §3 Explicitly allow adapter witness W for this asset (override → true): re-enable a denied
/// official default, or add a non-default adapter. Idempotent insert-or-update.
public fun allow_adapter<T, W: drop>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    let adapter = type_name::with_defining_ids<W>();
    set_adapter_override(registry, adapter, true);
    event::emit(AdapterAllowed<T> {
        registry: object::id(registry),
        adapter,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §3 Explicitly deny adapter witness W for this asset (override → false): opt this asset out of
/// an official default, or revoke a previously allowed adapter (§11.2: deprecated / compromised
/// adapters must be de-registerable, otherwise they become a permanent escape hatch). Idempotent
/// insert-or-update.
public fun deny_adapter<T, W: drop>(
    registry: &mut ComplianceRegistry<T>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    let adapter = type_name::with_defining_ids<W>();
    set_adapter_override(registry, adapter, false);
    event::emit(AdapterDenied<T> {
        registry: object::id(registry),
        adapter,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// Insert-or-update the per-asset override entry (VecMap has no upsert: update in place if the
/// key exists, else insert).
fun set_adapter_override<T>(registry: &mut ComplianceRegistry<T>, adapter: TypeName, v: bool) {
    if (registry.adapter_overrides.contains(&adapter)) {
        *registry.adapter_overrides.get_mut(&adapter) = v;
    } else {
        registry.adapter_overrides.insert(adapter, v);
    };
}

// === Guardian: direct Token→Coin opt-in + holder self-unwrap (§3) ===
//
// By default the to_coin action is closed to ordinary holders: only authorized adapters may
// turn Token<T> into bare Coin<T> (rules::verify_to_coin, gated by the official-adapter set and
// per-asset overrides). Some assets — e.g. those whose Coin form is meant to circulate freely on
// permissionless venues — want to let KYC-eligible holders unwrap directly, without routing
// through a registered adapter. This is an explicit per-asset opt-in (default off): the Guardian
// flips `direct_to_coin_enabled`, after which `to_coin` below lets a holder self-unwrap. The
// conversion re-runs the SAME compliance checks an adapter would (Requirement + freeze + lockup),
// then confirms the to_coin ActionRequest with the registry-held TokenPolicyCap (ADR-002: the cap
// is never lent out; the confirm happens entirely inside this gated function).

/// §3 Guardian enables the direct Token→Coin path for this asset (opt-in; idempotent).
public fun enable_direct_to_coin<T>(
    registry: &mut ComplianceRegistry<T>,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    registry.direct_to_coin_enabled = true;
    event::emit(DirectToCoinEnabled<T> { registry: object::id(registry) });
}

/// §3 Guardian disables the direct Token→Coin path for this asset (back to adapter-only unwrap;
/// idempotent). Existing Coin<T> already unwrapped is unaffected — this only closes the entry point.
public fun disable_direct_to_coin<T>(
    registry: &mut ComplianceRegistry<T>,
    ctx: &TxContext,
) {
    assert_guardian(registry, ctx.sender());
    registry.direct_to_coin_enabled = false;
    event::emit(DirectToCoinDisabled<T> { registry: object::id(registry) });
}

/// §3 Holder self-unwraps their own Token<T> into a bare Coin<T> through the direct path. Callable
/// by any holder once the Guardian has enabled `direct_to_coin_enabled`; returns the Coin<T> so it
/// is PTB-composable (deposit into a pool, pay, etc. in the same transaction). Guards mirror the
/// adapter to_coin rule (rules::verify_to_coin), so direct unwrap is no weaker than going through an
/// adapter:
/// 1. Direct path enabled for this asset (else EDirectToCoinDisabled — fail-closed default);
/// 2. Not globally paused (§10; the resulting Coin is the pause-controlled form);
/// 3. Holder passes the asset-level Requirement (§5.3; KYC re-verified live against KycRegistry);
/// 4. Holder is not in the freeze table (§5.5 / ADR-009);
/// 5. amount ≤ transferable balance = ledger balance − locked amount (§7.4; locked balance must
///    not escape the rights form via a direct unwrap, INV-5);
/// 6. Ledger debit (ADR-008; internally settles dividend pending first, INV-4) — recorded BEFORE
///    the object-layer conversion, same ordering as burn/redeem;
/// 7. token::to_coin + confirm_with_policy_cap (the registry-held cap authorizes the action after
///    the checks above have run; the AdapterToCoinRule is intentionally bypassed — there is no adapter).
public fun to_coin<T>(
    registry: &mut ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    deny_list: &DenyList,
    token: Token<T>,
    clock: &Clock,
    ctx: &mut TxContext,
): Coin<T> {
    let sender = ctx.sender();
    // 1. Opt-in gate (fail-closed: closed unless the Guardian explicitly enabled the direct path)
    assert!(registry.direct_to_coin_enabled, EDirectToCoinDisabled);
    // 2. Global pause (the unwrapped Coin<T> is the §10 pause-controlled form)
    assert_not_paused<T>(deny_list, ctx);
    // 3. Holder eligibility (asset-level Requirement)
    kyc::assert_eligible(kyc, sender, &registry.requirement, clock);
    // 4. Freeze table
    assert!(!registry.frozen.contains(sender), EConverterFrozen);
    let amount = token.value();
    // 5. Lockup table (locked balance must not escape via the unwrap, INV-5)
    assert!(
        amount <= transferable_balance(registry, ledger, sender, clock),
        EConverterExceedsTransferable,
    );
    // 6. Ledger debit first (ADR-008; insufficient balance aborts; the ledger write precedes the
    //    object-layer conversion, identical ordering to burn/redeem)
    rights_ledger::debit(ledger, sender, amount);
    // 7. Object-layer conversion: Token → Coin, then confirm with the registry-held policy cap
    let (out, request) = token::to_coin(token, ctx);
    token::confirm_with_policy_cap(&registry.policy_cap, request, ctx);

    event::emit(TokenConvertedToCoin<T> {
        registry: object::id(registry),
        addr: sender,
        identity_id: kyc::identity_of(kyc, sender),
        amount,
    });

    out
}

// === Lockup table writes (intra-package only: IPO claim, §7.4) ===

/// §7.4 Construct a lockup tranche.
public(package) fun new_lockup_tranche(unlock_at: u64, amount: u64): LockupTranche {
    LockupTranche { unlock_at, amount }
}

/// §7.4 Write lockup tranches to the lockup table at IPO claim time, following the offering.lockup tranche schedule.
public(package) fun add_lockups<T>(
    registry: &mut ComplianceRegistry<T>,
    addr: address,
    tranches: vector<LockupTranche>,
) {
    if (!registry.lockups.contains(addr)) {
        registry.lockups.add(addr, vector[]);
    };
    registry.lockups.borrow_mut(addr).append(tranches);
}

// === Internal ===

/// D7 / §10: Global pause flag check (deny_list v2 current-epoch semantics, consistent with
/// offering / dividend flows, fail-closed). Token mint/burn are not auto-intercepted by the
/// framework, so Issuer supply management entry points check explicitly.
fun assert_not_paused<T>(deny_list: &DenyList, ctx: &TxContext) {
    assert!(
        !coin::deny_list_v2_is_global_pause_enabled_current_epoch<T>(deny_list, ctx),
        EGloballyPaused,
    );
}

// === Views (shared by rules / adapters / IPO / dividend) ===

/// §5.5 / ADR-009 Whether an address is in the freeze table.
public fun is_frozen<T>(registry: &ComplianceRegistry<T>, addr: address): bool {
    registry.frozen.contains(addr)
}

/// INV-1 object-layer perspective of the second equation: reads total_supply through the internal
/// TreasuryCap (read-only; cap is never lent out, INV-6). In Phase 1 when no Coin<T> exits
/// (to_coin fully closed), it always holds that:
/// treasury_supply = ledger total_supply + retired (dead Tokens not yet burned count toward the object layer).
public fun treasury_supply<T>(registry: &ComplianceRegistry<T>): u64 {
    coin::total_supply(&registry.treasury_cap)
}

/// §7.4 Current locked amount for an address (computed on-the-fly from Clock; automatically zeroes out at unlock time, no transaction required).
public fun locked_amount<T>(registry: &ComplianceRegistry<T>, addr: address, clock: &Clock): u64 {
    if (!registry.lockups.contains(addr)) return 0;
    let now = clock.timestamp_ms();
    let mut locked = 0;
    registry.lockups.borrow(addr).do_ref!(|tranche| {
        if (tranche.unlock_at > now) {
            locked = locked + tranche.amount;
        };
    });
    locked
}

/// §7.4 Transferable balance = RightsLedger balance − locked amount
/// (shared by transfer rule and to_coin rule; prevents locked tokens from escaping via DeFi).
/// Returns 0 when locked amount >= ledger balance (fail-closed: anomalous states outside INV-5
/// must not permit any transfer).
public fun transferable_balance<T>(
    registry: &ComplianceRegistry<T>,
    ledger: &RightsLedger<T>,
    addr: address,
    clock: &Clock,
): u64 {
    let balance = rights_ledger::balance_of(ledger, addr);
    let locked = locked_amount(registry, addr, clock);
    if (locked >= balance) 0 else balance - locked
}

/// §5.3 Asset-level Requirement.
public fun requirement<T>(registry: &ComplianceRegistry<T>): Requirement {
    registry.requirement
}

/// §3 Per-asset override decision for an adapter witness (TypeName recorded using the
/// with_defining_ids convention). `some(true)` = explicitly allowed for this asset, `some(false)`
/// = explicitly denied, `none` = no override (the to_coin gate falls back to the global
/// official-adapter default in regulated_registry).
public fun adapter_override<T>(registry: &ComplianceRegistry<T>, adapter: TypeName): Option<bool> {
    if (registry.adapter_overrides.contains(&adapter)) {
        option::some(*registry.adapter_overrides.get(&adapter))
    } else {
        option::none()
    }
}

/// §3 Whether the direct Token→Coin path is currently enabled for this asset (opt-in; default false).
public fun is_direct_to_coin_enabled<T>(registry: &ComplianceRegistry<T>): bool {
    registry.direct_to_coin_enabled
}

/// Token decimals (one share = 10^decimals base units).
public fun decimals<T>(registry: &ComplianceRegistry<T>): u8 {
    registry.decimals
}

/// 10^decimals as u64 — the number of base units in one whole share. Safe because
/// `create` asserts decimals <= 18 (10^18 < u64::MAX).
fun pow10(decimals: u8): u64 {
    let mut result = 1u64;
    let mut i = 0u8;
    while (i < decimals) {
        result = result * 10;
        i = i + 1;
    };
    result
}

/// Whole-share guard: a securities token is indivisible, so any T amount must be an integer
/// number of shares (a multiple of 10^decimals). Fractional shares (e.g. 0.2) abort with
/// `EFractionalShares`. Enforced on issuer mint and on the offering lot_size.
public fun assert_whole_units<T>(registry: &ComplianceRegistry<T>, amount: u64) {
    assert!(amount % pow10(registry.decimals) == 0, EFractionalShares);
}

/// §4 Current Issuer address.
public fun issuer<T>(registry: &ComplianceRegistry<T>): address {
    registry.issuer
}

/// §4 Current KycAdmin address.
public fun kyc_admin<T>(registry: &ComplianceRegistry<T>): address {
    registry.kyc_admin
}

/// §4 Current Guardian address.
public fun guardian<T>(registry: &ComplianceRegistry<T>): address {
    registry.guardian
}

/// §4 Pending recipient address for the Issuer role (two-step protocol; None = no nomination).
public fun pending_issuer<T>(registry: &ComplianceRegistry<T>): Option<address> {
    registry.pending_issuer
}

/// §4 Pending recipient address for the KycAdmin role.
public fun pending_kyc_admin<T>(registry: &ComplianceRegistry<T>): Option<address> {
    registry.pending_kyc_admin
}

/// §4 Pending recipient address for the Guardian role.
public fun pending_guardian<T>(registry: &ComplianceRegistry<T>): Option<address> {
    registry.pending_guardian
}
