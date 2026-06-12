/// §5 KYC Identity Layer: KycRegistry (platform-level shared singleton) + KycSbt (wallet credential).
///
/// - ADR-011 / §5.1-1: Registry is authoritative; SBT is a credential — all eligibility checks
///   (rule / adapter / IPO / distribution) query KycRegistry by address; KycSbt does not
///   participate in verification logic.
/// - §5.1-2: Platform-level singleton; one KYC serves all assets. Per-asset Requirements are
///   stored in each asset's ComplianceRegistry (see compliance_registry module).
/// - §5.1-3: Zero on-chain PII — stores only an opaque identity_id and coarse-grained attributes.
/// - D9 (§5.2): Addresses per identity ≤ 8 (identity aggregate checks must iterate over all
///   addresses; the cap prevents gas amplification by a large number of addresses). An `unbind`
///   function is provided; exceeding the cap requires unbinding before binding a new address.
///
/// Authority model (kyc-authority-redesign-2026-06-12.md, REVISED FINAL DIRECTION): a 3-tier,
/// address-based, per-operator-accountable model — NO bearer capabilities (closes M-3; nothing
/// to one-shot-sweep). Authority is membership in a table inside the shared registry:
/// - platform_admin (global root, `address`, two-step propose/accept transfer): onboards/offboards
///   institutions; recovery; platform-level revoke/renew/unbind.
/// - Issuer (institution): stable `issuer_id: u64` → IssuerInfo { admin, pending_admin, active, .. };
///   the admin manages the institution's operators (self-service) and may two-step-rotate itself.
/// - Operators: `operators: Table<address, OperatorInfo>` — one address → one issuer. Operators do
///   attest / renew / revoke / rebind / unbind; the calling operator (`ctx.sender()`) is recorded in
///   every event for on-chain accountability (追责), and each entry is attributed to its `issuer_id`.
module lockstream::kyc;

use sui::clock::Clock;
use sui::event;
use sui::table::{Self, Table};

// === Constants ===

/// D9 (§5.2): Maximum number of addresses per identity.
const MAX_ADDRESSES_PER_IDENTITY: u64 = 8;

// === Error Codes (3000 range, §5) ===

/// §5.4 Issuer is not registered in the registry.
const EIssuerNotRegistered: u64 = 3000;
/// §5.4 Issuer has been deactivated (new attestations stop after issuer exits).
const EIssuerInactive: u64 = 3001;
/// §5.3 Eligibility check step 1: entry does not exist.
const EEntryNotFound: u64 = 3002;
/// §5.3 Eligibility check step 2: entry has been revoked.
const EEntryRevoked: u64 = 3003;
/// §5.3 Eligibility check step 3: entry has expired.
const EEntryExpired: u64 = 3004;
/// §5.3 Eligibility check step 4: jurisdiction matches blocked_jurisdictions (negative check takes priority).
const EJurisdictionBlocked: u64 = 3005;
/// §5.3 Eligibility check step 5: allowed_jurisdictions is non-empty and jurisdiction is not matched.
const EJurisdictionNotAllowed: u64 = 3006;
/// §5.3 Eligibility check step 6: investor class is below min_investor_class.
const EInvestorClassTooLow: u64 = 3007;
/// §5.4 attest: address already has an unrevoked entry.
const EAddressAlreadyAttested: u64 = 3008;
/// §5.4 rebind: new and old addresses have different identity_ids.
const EIdentityMismatch: u64 = 3009;
/// D9 (§5.2): Identity has reached the address limit (≤ 8); must unbind before binding a new address.
const ETooManyAddresses: u64 = 3010;
/// D9 unbind: entry is not revoked and cannot be unbound (unbinding an active entry would break
/// identity aggregate quota integrity; must revoke first).
const EEntryNotRevoked: u64 = 3011;
/// §5.4 renew: caller's issuer is not the original issuer of the entry (renewal is restricted to the
/// original issuer or platform to narrow the blast radius of a compromised issuer, §11).
const EIssuerMismatch: u64 = 3012;
/// §5.6 Caller is not the platform_admin (global root tier).
const ENotPlatformAdmin: u64 = 3013;
/// §5.6 Caller is not the admin of the target issuer (institution tier).
const ENotIssuerAdmin: u64 = 3014;
/// §5.6 Operator (ctx.sender()) is not registered in the operators table.
const EOperatorNotRegistered: u64 = 3015;
/// §5.6 Operator (ctx.sender()) is registered but has been deactivated.
const EOperatorInactive: u64 = 3016;
/// §5.6 add_operator: the address is already registered as an operator (one address → one issuer).
const EOperatorAlreadyRegistered: u64 = 3017;
/// §5.6 Two-step transfer (platform_admin / issuer admin): no pending nomination on accept / cancel.
const ENoPendingTransfer: u64 = 3018;
/// §5.6 Two-step transfer (platform_admin / issuer admin): caller is not the nominated recipient.
const ENotPendingHolder: u64 = 3019;
/// Internal invariant violated (entry exists implies address must be in its identity's address set).
const EInternalInvariant: u64 = 3099;

// === Object Model (§5.2) ===

/// §5.2 Platform-level shared singleton; authoritative record of address → KYC status.
///
/// Authority lives in this object (no bearer caps): `platform_admin` is the global root; `issuers`
/// maps a stable `issuer_id` to its controlling `admin`; `operators` maps each operator address to
/// the issuer it acts for. All authority checks resolve `ctx.sender()` against these tables.
public struct KycRegistry has key {
    id: UID,
    /// §5.6 Global root: onboards/offboards issuers, recovery, platform-level revoke/renew/unbind.
    /// Two-step propose/accept transfer (mirrors compliance_registry roles).
    platform_admin: address,
    /// §5.6 Pending recipient for the platform_admin two-step transfer (None = no nomination).
    pending_platform_admin: Option<address>,
    /// §5.2 Issuer (institution) registry: stable issuer_id → IssuerInfo. Issuer admission and
    /// accountability are governed by off-chain operating agreements (§5.6).
    issuers: Table<u64, IssuerInfo>,
    /// §5.6 Operator registry: operator address → OperatorInfo (one address acts for one issuer).
    operators: Table<address, OperatorInfo>,
    /// Address → KYC status (authoritative).
    entries: Table<address, KycEntry>,
    /// identity_id → set of associated addresses (the same natural person/entity may link multiple
    /// addresses; IPO quota and compliance reports are aggregated by identity, §5.2 / §7;
    /// per identity ≤ 8, D9).
    identities: Table<vector<u8>, vector<address>>,
    /// §5.6 Monotonic issuer_id allocator (stable identity that survives admin/operator rotation).
    next_issuer_id: u64,
}

/// §5.2 Issuer (institution) information. `issuer_id` (the table key) is the stable identity;
/// `admin` is the institution's controlling address and may rotate (self-service two-step, or
/// platform recovery override) without changing `issuer_id`, preserving attestation attribution.
public struct IssuerInfo has store {
    /// Institution controlling address: manages this issuer's operators; multisig-compatible.
    admin: address,
    /// Pending recipient for the issuer-admin two-step self-rotation (None = no nomination).
    pending_admin: Option<address>,
    /// After deactivation, existing entries remain valid until their individual expiry; new
    /// attestations stop, and all of this issuer's operators are blocked from attesting (§5.4).
    active: bool,
    registered_at: u64,
}

/// §5.6 Operator information: the issuer this address acts for, and whether it is active.
/// Operators perform attest/renew/revoke/rebind/unbind; each event records the operator address.
public struct OperatorInfo has store {
    issuer_id: u64,
    active: bool,
}

/// §5.2 Address-level KYC status.
public struct KycEntry has store {
    /// Opaque identifier for the off-chain KYC record (salted hash / UUID), no PII.
    identity_id: vector<u8>,
    /// ISO 3166-1 numeric.
    jurisdiction: u16,
    /// 0 retail / 1 professional / 2 institutional.
    investor_class: u8,
    /// ms; KYC validity period (typically 1–2 years, set by operations).
    expires_at: u64,
    /// Stable identity of the attesting issuer (institution); survives admin/operator rotation.
    issuer_id: u64,
    revoked: bool,
    sbt_id: ID,
}

/// §5.2 Wallet-visible credential (key-only; no transfer function = soulbound). Does not participate in eligibility checks.
public struct KycSbt has key {
    id: UID,
    identity_id: vector<u8>,
    /// Stable identity of the attesting issuer (institution).
    issuer_id: u64,
    issued_at: u64,
}

/// §5.3 Eligibility predicate (per asset / per issuance configuration).
public struct Requirement has copy, drop, store {
    /// Negative check takes priority (Reg S = block US).
    blocked_jurisdictions: vector<u16>,
    /// If non-empty, jurisdiction must match (empty = unrestricted).
    allowed_jurisdictions: vector<u16>,
    min_investor_class: u8,
}

// === Events ===

/// §5.4 Issuer (institution) registered. `admin` is the institution's initial controlling address.
public struct IssuerRegistered has copy, drop {
    issuer_id: u64,
    admin: address,
    timestamp_ms: u64,
}

/// §5.4 Issuer deactivated (exited): new attestations stop; its operators can no longer attest.
public struct IssuerDeactivated has copy, drop {
    issuer_id: u64,
    timestamp_ms: u64,
}

/// §5.4 Issuer reactivated by the platform_admin.
public struct IssuerReactivated has copy, drop {
    issuer_id: u64,
    timestamp_ms: u64,
}

/// §5.6 Issuer admin rotated by the platform_admin (recovery override; loud event by design — this is
/// an identity-preserving takeover power, see redesign doc §C).
public struct IssuerAdminRotated has copy, drop {
    issuer_id: u64,
    old_admin: address,
    new_admin: address,
    timestamp_ms: u64,
}

/// §5.6 Issuer-admin two-step self-rotation: step 1 (current admin nominates a recipient; overwriting).
public struct IssuerAdminProposed has copy, drop {
    issuer_id: u64,
    current_admin: address,
    proposed_admin: address,
    timestamp_ms: u64,
}

/// §5.6 Issuer-admin two-step self-rotation: nomination cancelled (current admin withdraws before accept).
public struct IssuerAdminProposalCancelled has copy, drop {
    issuer_id: u64,
    current_admin: address,
    cancelled_admin: address,
    timestamp_ms: u64,
}

/// §5.6 Issuer-admin two-step self-rotation: step 2 (nominated address accepts, takes effect).
public struct IssuerAdminTransferred has copy, drop {
    issuer_id: u64,
    old_admin: address,
    new_admin: address,
    timestamp_ms: u64,
}

/// §5.6 Operator added by the issuer admin.
public struct OperatorAdded has copy, drop {
    issuer_id: u64,
    operator: address,
    timestamp_ms: u64,
}

/// §5.6 Operator deactivated by the issuer admin (e.g. key compromise; named in past events for forensics).
public struct OperatorDeactivated has copy, drop {
    issuer_id: u64,
    operator: address,
    timestamp_ms: u64,
}

/// §5.6 Operator reactivated by the issuer admin.
public struct OperatorReactivated has copy, drop {
    issuer_id: u64,
    operator: address,
    timestamp_ms: u64,
}

/// §5.6 platform_admin two-step transfer: step 1 (current platform_admin nominates a recipient; overwriting).
public struct PlatformAdminProposed has copy, drop {
    current_admin: address,
    proposed_admin: address,
    timestamp_ms: u64,
}

/// §5.6 platform_admin two-step transfer: nomination cancelled (current platform_admin withdraws before accept).
public struct PlatformAdminProposalCancelled has copy, drop {
    current_admin: address,
    cancelled_admin: address,
    timestamp_ms: u64,
}

/// §5.6 platform_admin two-step transfer: step 2 (nominated address accepts, takes effect).
public struct PlatformAdminTransferred has copy, drop {
    old_admin: address,
    new_admin: address,
    timestamp_ms: u64,
}

/// §5.4 Attestation: writes KycEntry + mints KycSbt. `operator` = the attesting operator (ctx.sender()),
/// recorded for accountability (追责); `issuer_id` = the attributed institution.
public struct KycAttested has copy, drop {
    addr: address,
    identity_id: vector<u8>,
    issuer_id: u64,
    operator: address,
    jurisdiction: u16,
    investor_class: u8,
    expires_at: u64,
    sbt_id: ID,
    timestamp_ms: u64,
}

/// §5.4 Renewal (updates only the registry; does not touch the user's SBT object).
/// `operator` = the operator that performed the renewal (ctx.sender()); for platform renewals
/// this is the platform_admin address.
public struct KycRenewed has copy, drop {
    addr: address,
    identity_id: vector<u8>,
    new_expires_at: u64,
    operator: address,
    timestamp_ms: u64,
}

/// §5.4 Revocation (takes effect immediately across the entire platform). `by` = the address that
/// performed the revocation (operator or platform_admin), recorded for accountability.
public struct KycRevoked has copy, drop {
    addr: address,
    identity_id: vector<u8>,
    by: address,
    timestamp_ms: u64,
}

/// §5.4 Rebind: revoke old address entry + attest new address under the same identity_id.
/// (Positions are subsequently handled via ADR-009 invalidate-and-reissue;
/// see compliance_registry::force_reissue.) `operator` = the operator that performed the rebind.
public struct AddressRebound has copy, drop {
    identity_id: vector<u8>,
    old_addr: address,
    new_addr: address,
    operator: address,
    timestamp_ms: u64,
}

/// D9 Unbind: revoked address is removed from the identity's address set (entry is also deleted;
/// the address can be re-attested).
public struct AddressUnbound has copy, drop {
    identity_id: vector<u8>,
    addr: address,
    timestamp_ms: u64,
}

// === Initialization ===

/// §5.1-2 / ADR-011: The platform-level shared singleton is created by the module `init` —
/// one KYC serves all assets. `init` cannot be called more than once or externally; singleton
/// guarantees are enforced by the language (eliminates the attack surface of "calling a public
/// constructor multiple times to create parallel KycRegistry instances, bypassing admission checks
/// with a counterfeit registry"). The deployer becomes the initial `platform_admin` (an address,
/// not a bearer cap — no object is minted or transferred; M-3 closed).
///
/// Implementation note (ID pinning as defense-in-depth, evaluation conclusion): eligibility checks
/// in rules / adapters (verify_transfer / verify_from_coin / verify_to_coin, etc.) operate on the
/// `&KycRegistry` reference passed by the caller in a PTB. After this change only **one**
/// KycRegistry can exist on-chain (created once by init; no public constructor), so the attack
/// of "passing a counterfeit registry reference" is invalid at the language level — there is no
/// second legitimate KycRegistry object to pass. Therefore, no additional authoritative KycRegistry
/// ID is recorded in ComplianceRegistry for assert comparison: that would be redundant defense-in-depth
/// that requires widening the issuance::create_asset signature and threading `&KycRegistry` through
/// all rule calls, with a poor cost-to-benefit ratio. Residual risk: if a public KycRegistry
/// construction path is reintroduced in the future, ID pinning must be reinstated at that time
/// (see technical-design.md §5.2 / decisions.md ADR-011).
fun init(ctx: &mut TxContext) {
    let registry = KycRegistry {
        id: object::new(ctx),
        platform_admin: ctx.sender(),
        pending_platform_admin: option::none(),
        issuers: table::new(ctx),
        operators: table::new(ctx),
        entries: table::new(ctx),
        identities: table::new(ctx),
        next_issuer_id: 0,
    };
    transfer::share_object(registry);
}

// === Platform Admin: Two-Step Transfer (§5.6) ===
//
// One-step transfer is intentionally avoided: a mis-transferred platform_admin address would
// permanently surrender the global root (issuer onboarding, recovery, platform-level
// revoke/renew/unbind). Under the two-step protocol a transfer only takes effect after the
// nominated recipient accepts; before accept the current platform_admin retains full authority and
// may cancel (cancel_platform_admin_proposal) or overwrite the nomination (latest takes precedence).

/// §5.6 Nominate a new platform_admin (current platform_admin only; overwriting).
public fun propose_platform_admin(
    registry: &mut KycRegistry,
    new_admin: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    registry.pending_platform_admin = option::some(new_admin);
    event::emit(PlatformAdminProposed {
        current_admin: registry.platform_admin,
        proposed_admin: new_admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §5.6 Cancel the pending platform_admin nomination (current platform_admin only; aborts if none).
public fun cancel_platform_admin_proposal(
    registry: &mut KycRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    assert!(registry.pending_platform_admin.is_some(), ENoPendingTransfer);
    let cancelled_admin = registry.pending_platform_admin.extract();
    event::emit(PlatformAdminProposalCancelled {
        current_admin: registry.platform_admin,
        cancelled_admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §5.6 Accept the platform_admin role (nominated address only; clears the nomination on taking effect).
public fun accept_platform_admin(
    registry: &mut KycRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(registry.pending_platform_admin.is_some(), ENoPendingTransfer);
    assert!(registry.pending_platform_admin.contains(&ctx.sender()), ENotPendingHolder);
    let old_admin = registry.platform_admin;
    registry.platform_admin = registry.pending_platform_admin.extract();
    event::emit(PlatformAdminTransferred {
        old_admin,
        new_admin: registry.platform_admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Issuer Management (platform_admin tier, §5.4 / §5.6) ===

/// §5.6 Register an issuer (institution): allocate a stable `issuer_id`, record IssuerInfo with the
/// given controlling `admin` address. No bearer cap is minted — authority is membership in the table.
/// Returns the new `issuer_id` (the institution's stable identity).
public fun register_issuer(
    registry: &mut KycRegistry,
    admin: address,
    clock: &Clock,
    ctx: &TxContext,
): u64 {
    assert_platform_admin(registry, ctx.sender());
    let issuer_id = registry.next_issuer_id;
    registry.next_issuer_id = issuer_id + 1;
    let timestamp_ms = clock.timestamp_ms();
    registry.issuers.add(issuer_id, IssuerInfo {
        admin,
        pending_admin: option::none(),
        active: true,
        registered_at: timestamp_ms,
    });
    event::emit(IssuerRegistered { issuer_id, admin, timestamp_ms });
    issuer_id
}

/// §5.4 Issuer exit: stops new attestations; existing entries remain valid until their individual
/// expiry. The issuer's operators are gated on `issuers[issuer_id].active` at attest time, so
/// deactivation halts all of them at once.
public fun deactivate_issuer(
    registry: &mut KycRegistry,
    issuer_id: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    assert!(registry.issuers.contains(issuer_id), EIssuerNotRegistered);
    let info = registry.issuers.borrow_mut(issuer_id);
    assert!(info.active, EIssuerInactive);
    info.active = false;
    event::emit(IssuerDeactivated { issuer_id, timestamp_ms: clock.timestamp_ms() });
}

/// §5.4 Reactivate a previously deactivated issuer (platform_admin).
public fun reactivate_issuer(
    registry: &mut KycRegistry,
    issuer_id: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    assert!(registry.issuers.contains(issuer_id), EIssuerNotRegistered);
    let info = registry.issuers.borrow_mut(issuer_id);
    assert!(!info.active, EIssuerInactive);
    info.active = true;
    event::emit(IssuerReactivated { issuer_id, timestamp_ms: clock.timestamp_ms() });
}

/// §5.6 Rotate an issuer's controlling `admin` (platform_admin recovery override): used when the
/// institution's admin key is lost or compromised and it cannot self-rotate. Sets the new admin and
/// clears any pending self-rotation nomination. Emits a loud event by design — this is an
/// identity-preserving takeover power (see redesign doc §C).
public fun rotate_issuer_admin(
    registry: &mut KycRegistry,
    issuer_id: u64,
    new_admin: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    assert!(registry.issuers.contains(issuer_id), EIssuerNotRegistered);
    let info = registry.issuers.borrow_mut(issuer_id);
    let old_admin = info.admin;
    info.admin = new_admin;
    info.pending_admin = option::none();
    event::emit(IssuerAdminRotated {
        issuer_id,
        old_admin,
        new_admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Issuer Admin: Operator Management & Two-Step Self-Rotation (§5.6) ===

/// §5.6 Add an operator to an issuer (issuer admin only). The operator address is gated to one
/// issuer (EOperatorAlreadyRegistered if already registered, anywhere). The issuer must be active.
public fun add_operator(
    registry: &mut KycRegistry,
    issuer_id: u64,
    operator: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_issuer_admin(registry, issuer_id, ctx.sender());
    assert!(registry.issuers.borrow(issuer_id).active, EIssuerInactive);
    assert!(!registry.operators.contains(operator), EOperatorAlreadyRegistered);
    registry.operators.add(operator, OperatorInfo { issuer_id, active: true });
    event::emit(OperatorAdded { issuer_id, operator, timestamp_ms: clock.timestamp_ms() });
}

/// §5.6 Deactivate an operator (issuer admin only): the caller must be the admin of the operator's
/// issuer. Past events still name the operator (forensics); future attest/renew/etc. are blocked.
public fun deactivate_operator(
    registry: &mut KycRegistry,
    operator: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(registry.operators.contains(operator), EOperatorNotRegistered);
    let issuer_id = registry.operators.borrow(operator).issuer_id;
    assert_issuer_admin(registry, issuer_id, ctx.sender());
    let info = registry.operators.borrow_mut(operator);
    assert!(info.active, EOperatorInactive);
    info.active = false;
    event::emit(OperatorDeactivated { issuer_id, operator, timestamp_ms: clock.timestamp_ms() });
}

/// §5.6 Reactivate a previously deactivated operator (issuer admin of the operator's issuer).
public fun reactivate_operator(
    registry: &mut KycRegistry,
    operator: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(registry.operators.contains(operator), EOperatorNotRegistered);
    let issuer_id = registry.operators.borrow(operator).issuer_id;
    assert_issuer_admin(registry, issuer_id, ctx.sender());
    let info = registry.operators.borrow_mut(operator);
    assert!(!info.active, EOperatorInactive);
    info.active = true;
    event::emit(OperatorReactivated { issuer_id, operator, timestamp_ms: clock.timestamp_ms() });
}

/// §5.6 Nominate a new admin for an issuer (current issuer admin only; overwriting). Two-step
/// self-rotation: the new admin must accept (recoverable; a mis-typed address does not lose control).
public fun propose_issuer_admin(
    registry: &mut KycRegistry,
    issuer_id: u64,
    new_admin: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_issuer_admin(registry, issuer_id, ctx.sender());
    let info = registry.issuers.borrow_mut(issuer_id);
    info.pending_admin = option::some(new_admin);
    event::emit(IssuerAdminProposed {
        issuer_id,
        current_admin: info.admin,
        proposed_admin: new_admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §5.6 Cancel the pending issuer-admin nomination (current issuer admin only; aborts if none).
public fun cancel_issuer_admin_proposal(
    registry: &mut KycRegistry,
    issuer_id: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_issuer_admin(registry, issuer_id, ctx.sender());
    let info = registry.issuers.borrow_mut(issuer_id);
    assert!(info.pending_admin.is_some(), ENoPendingTransfer);
    let cancelled_admin = info.pending_admin.extract();
    event::emit(IssuerAdminProposalCancelled {
        issuer_id,
        current_admin: info.admin,
        cancelled_admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// §5.6 Accept the issuer-admin role (nominated address only; clears the nomination on taking effect).
public fun accept_issuer_admin(
    registry: &mut KycRegistry,
    issuer_id: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(registry.issuers.contains(issuer_id), EIssuerNotRegistered);
    let info = registry.issuers.borrow_mut(issuer_id);
    assert!(info.pending_admin.is_some(), ENoPendingTransfer);
    assert!(info.pending_admin.contains(&ctx.sender()), ENotPendingHolder);
    let old_admin = info.admin;
    info.admin = info.pending_admin.extract();
    event::emit(IssuerAdminTransferred {
        issuer_id,
        old_admin,
        new_admin: info.admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Lifecycle (operator tier, §5.4) ===

/// §5.4 Attest: after off-chain KYC passes, an operator writes a KycEntry and mints a KycSbt
/// to the user's address. identity_id is the opaque identifier for the off-chain record
/// (§5.1-3 zero PII). Authority: `ctx.sender()` must be an active operator whose issuer is active;
/// the entry is attributed to the operator's `issuer_id` and the event records the operator address.
///
/// - Address already has an **unrevoked** entry → abort EAddressAlreadyAttested; a revoked entry
///   may be overwritten (re-KYC, §5.5). When overwriting, if the identity changes, the address
///   is removed from the old identity's address set.
/// - Identity address set maintenance: dedup-append; abort ETooManyAddresses if limit (8)
///   is exceeded (D9).
public fun attest(
    registry: &mut KycRegistry,
    addr: address,
    identity_id: vector<u8>,
    jurisdiction: u16,
    investor_class: u8,
    expires_at: u64,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let operator = ctx.sender();
    let issuer_id = resolve_active_operator(registry, operator);
    assert!(registry.issuers.borrow(issuer_id).active, EIssuerInactive);
    attest_internal(
        registry,
        issuer_id,
        operator,
        addr,
        identity_id,
        jurisdiction,
        investor_class,
        expires_at,
        clock,
        ctx,
    );
}

/// §5.4 Renew: **only an operator of the entry's original issuer** may update expires_at (updates
/// only the registry; does not touch the user's SBT object). Entries issued by another institution
/// cannot be renewed (EIssuerMismatch) — renewal extends admission validity, restricting it to the
/// original issuer or platform narrows the blast radius of a compromised issuer (§11).
/// A revoked entry cannot be renewed (re-KYC required); an expired entry can be renewed
/// (renewal restores eligibility). The operator's issuer must be active — deactivated issuers'
/// "new attestations stopped" covers extending validity periods (§5.4).
public fun renew(
    registry: &mut KycRegistry,
    addr: address,
    new_expires_at: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    let operator = ctx.sender();
    let issuer_id = resolve_active_operator(registry, operator);
    assert!(registry.issuers.borrow(issuer_id).active, EIssuerInactive);
    assert!(registry.entries.contains(addr), EEntryNotFound);
    assert!(registry.entries.borrow(addr).issuer_id == issuer_id, EIssuerMismatch);
    renew_internal(registry, addr, new_expires_at, operator, clock);
}

/// §5.4 Renew (platform admin role): renewal path when the original issuer has exited or is
/// unreachable; not restricted by entry.issuer_id.
public fun renew_by_platform(
    registry: &mut KycRegistry,
    addr: address,
    new_expires_at: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    assert!(registry.entries.contains(addr), EEntryNotFound);
    renew_internal(registry, addr, new_expires_at, ctx.sender(), clock);
}

/// §5.4 Revoke (operator): sets revoked, takes effect immediately across the entire platform.
/// Revocation is a risk-reduction action; only requires the caller to be a registered ACTIVE
/// operator — the operator's issuer need NOT be active (an exited issuer's operators can still
/// revoke to stop the bleeding). The event records the revoking operator (`by`).
///
/// The asymmetry with renew is intentional: renewal (extending admission) is restricted to the
/// original issuer or platform (EIssuerMismatch, narrowing the blast radius of a compromised
/// issuer), whereas revocation (risk-reduction direction) remains executable by **any active
/// operator** — having more parties that can stop the bleeding is better than fewer.
public fun revoke(
    registry: &mut KycRegistry,
    addr: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    let operator = ctx.sender();
    // Broad: only requires a registered, active operator (issuer active not required).
    assert_active_operator_registered(registry, operator);
    revoke_internal(registry, addr, operator, clock);
}

/// §5.4 Revoke (platform admin role).
public fun revoke_by_platform(
    registry: &mut KycRegistry,
    addr: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    revoke_internal(registry, addr, ctx.sender(), clock);
}

/// §5.4 Batch revocation (platform emergency tool; used when an issuer exits).
/// Idempotent semantics (intentional, specific to emergency tools): already-revoked addresses
/// in the list are skipped; a non-existent entry still aborts (EEntryNotFound — list errors
/// must be corrected).
public fun revoke_batch(
    registry: &mut KycRegistry,
    addrs: vector<address>,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    let by = ctx.sender();
    addrs.do!(|addr| {
        assert!(registry.entries.contains(addr), EEntryNotFound);
        if (!registry.entries.borrow(addr).revoked) {
            revoke_internal(registry, addr, by, clock);
        };
    });
}

/// §5.4 Rebind / lost key: revoke the old address entry → attest a new address under the same
/// identity_id (mint new KycSbt). Identity-level quota records are unaffected; positions follow
/// ADR-009 invalidate-and-reissue (compliance_registry::force_reissue). Authority: `ctx.sender()`
/// must be an active operator whose issuer is active; the new entry is attributed to that issuer_id.
///
/// - Old entry must exist; if already revoked (lost-key stop-the-bleeding scenario), proceed
///   directly to attesting the new address.
/// - If the new address already has an entry: identity must match (EIdentityMismatch) and must
///   already be revoked (otherwise EAddressAlreadyAttested).
/// - Old address is retained in the identity's address set (quota aggregate record);
///   if the address set exceeds the limit after adding the new address, abort (must unbind first, D9).
/// - New entry inherits jurisdiction / investor_class from the old entry.
public fun rebind_address(
    registry: &mut KycRegistry,
    old_addr: address,
    new_addr: address,
    expires_at: u64,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let operator = ctx.sender();
    let issuer_id = resolve_active_operator(registry, operator);
    assert!(registry.issuers.borrow(issuer_id).active, EIssuerInactive);
    assert!(registry.entries.contains(old_addr), EEntryNotFound);
    let old_entry = registry.entries.borrow(old_addr);
    let identity_id = old_entry.identity_id;
    let jurisdiction = old_entry.jurisdiction;
    let investor_class = old_entry.investor_class;
    // New and old addresses must belong to the same identity (§5.4 rebind = migration within the same identity).
    if (registry.entries.contains(new_addr)) {
        assert!(registry.entries.borrow(new_addr).identity_id == identity_id, EIdentityMismatch);
    };
    let timestamp_ms = clock.timestamp_ms();
    // Revoke the old address (if not already revoked).
    let old_entry_mut = registry.entries.borrow_mut(old_addr);
    if (!old_entry_mut.revoked) {
        old_entry_mut.revoked = true;
        event::emit(KycRevoked { addr: old_addr, identity_id, by: operator, timestamp_ms });
    };
    // Attest the new address under the same identity (includes address set limit and unrevoked entry checks).
    attest_internal(
        registry,
        issuer_id,
        operator,
        new_addr,
        identity_id,
        jurisdiction,
        investor_class,
        expires_at,
        clock,
        ctx,
    );
    event::emit(AddressRebound { identity_id, old_addr, new_addr, operator, timestamp_ms });
}

/// D9 Unbind: remove a **revoked** address from the identity's address set and delete its entry,
/// freeing up an address slot for that identity (per identity ≤ 8; exceeding the limit requires
/// unbinding before binding a new address). After unbinding, the address can be re-attested
/// under any identity; the old KycSbt in the user's wallet does not participate in eligibility
/// checks (ADR-011) and does not need to be reclaimed. Authority: any registered ACTIVE operator
/// (risk-reduction / cleanup direction; issuer active not required).
public fun unbind(
    registry: &mut KycRegistry,
    addr: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_active_operator_registered(registry, ctx.sender());
    unbind_internal(registry, addr, clock);
}

/// D9 Unbind (platform admin role): cleanup path after all issuers have exited.
public fun unbind_by_platform(
    registry: &mut KycRegistry,
    addr: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert_platform_admin(registry, ctx.sender());
    unbind_internal(registry, addr, clock);
}

// === Verification Path (§5.3) ===

/// §5.3 Construct an eligibility predicate.
public fun new_requirement(
    blocked_jurisdictions: vector<u16>,
    allowed_jurisdictions: vector<u16>,
    min_investor_class: u8,
): Requirement {
    Requirement { blocked_jurisdictions, allowed_jurisdictions, min_investor_class }
}

/// §5.3 Eligibility determination, in order: entry exists → not revoked → not expired →
/// not in blocked → allowed matched (if non-empty) → class sufficient.
/// Any step failing results in rejection (no silent degradation).
public fun is_eligible(
    registry: &KycRegistry,
    addr: address,
    req: &Requirement,
    clock: &Clock,
): bool {
    check_eligibility(registry, addr, req, clock) == 0
}

/// §5.3 Assert variant: with typed error codes (EEntryNotFound / EEntryRevoked /
/// EEntryExpired / EJurisdictionBlocked / EJurisdictionNotAllowed /
/// EInvestorClassTooLow).
public fun assert_eligible(
    registry: &KycRegistry,
    addr: address,
    req: &Requirement,
    clock: &Clock,
) {
    let code = check_eligibility(registry, addr, req, clock);
    assert!(code == 0, code);
}

/// §5.5 KYC validity (excluding Requirement checks): entry exists, not revoked, not expired.
/// Failure = frozen across the entire platform; pending renewal / re-KYC or ADR-009 relief.
public fun is_valid(registry: &KycRegistry, addr: address, clock: &Clock): bool {
    if (!registry.entries.contains(addr)) return false;
    let entry = registry.entries.borrow(addr);
    !entry.revoked && clock.timestamp_ms() < entry.expires_at
}

// === Views ===

/// §5.2 Address → identity_id (used by §8.4 events and §7 identity aggregate quota).
/// Aborts with EEntryNotFound if the entry does not exist.
public fun identity_of(registry: &KycRegistry, addr: address): vector<u8> {
    assert!(registry.entries.contains(addr), EEntryNotFound);
    registry.entries.borrow(addr).identity_id
}

/// §5.2 Non-aborting variant of address → identity_id: returns some if entry exists, none otherwise.
/// Used by the relief path (compliance_registry::force_reissue) to fill event metadata for addresses
/// that have been unbound (entry deleted) — when absent, the event carries an empty identity
/// rather than aborting and failing relief.
public fun try_identity_of(registry: &KycRegistry, addr: address): Option<vector<u8>> {
    if (!registry.entries.contains(addr)) return option::none();
    option::some(registry.entries.borrow(addr).identity_id)
}

/// §5.2 identity_id → set of associated addresses (includes revoked-but-not-unbound addresses —
/// quota aggregate records; §5.4 "identity-level quota records are unaffected").
/// Returns an empty set for an unknown identity.
public fun addresses_of(registry: &KycRegistry, identity_id: vector<u8>): vector<address> {
    if (!registry.identities.contains(identity_id)) return vector[];
    *registry.identities.borrow(identity_id)
}

/// Whether an entry exists for the address.
public fun contains(registry: &KycRegistry, addr: address): bool {
    registry.entries.contains(addr)
}

/// Jurisdiction code for the address (§8.4 on-chain withholding placeholder; queried against
/// the tax rate table if activated by legal). Aborts with EEntryNotFound if entry does not exist.
public fun jurisdiction_of(registry: &KycRegistry, addr: address): u16 {
    assert!(registry.entries.contains(addr), EEntryNotFound);
    registry.entries.borrow(addr).jurisdiction
}

/// Investor class for the address (0 retail / 1 professional / 2 institutional).
/// Aborts with EEntryNotFound if entry does not exist.
public fun investor_class_of(registry: &KycRegistry, addr: address): u8 {
    assert!(registry.entries.contains(addr), EEntryNotFound);
    registry.entries.borrow(addr).investor_class
}

// === Requirement Accessors ===

/// §5.3 blocked_jurisdictions
public fun blocked_jurisdictions(req: &Requirement): vector<u16> {
    req.blocked_jurisdictions
}

/// §5.3 allowed_jurisdictions
public fun allowed_jurisdictions(req: &Requirement): vector<u16> {
    req.allowed_jurisdictions
}

/// §5.3 min_investor_class
public fun min_investor_class(req: &Requirement): u8 {
    req.min_investor_class
}

// === Internal Functions ===

/// §5.3 Eligibility check chain: returns 0 (pass) or the error code for the failing step.
/// Shared implementation for is_eligible and assert_eligible to guarantee consistent check
/// order and fail-closed behavior (INV-14).
fun check_eligibility(
    registry: &KycRegistry,
    addr: address,
    req: &Requirement,
    clock: &Clock,
): u64 {
    // 1. Entry exists.
    if (!registry.entries.contains(addr)) return EEntryNotFound;
    let entry = registry.entries.borrow(addr);
    // 2. Not revoked.
    if (entry.revoked) return EEntryRevoked;
    // 3. Not expired (expires_at itself is considered expired: valid interval is [issued, expires_at)).
    if (clock.timestamp_ms() >= entry.expires_at) return EEntryExpired;
    // 4. Not in blocked (negative check takes priority, evaluated before allowed).
    if (req.blocked_jurisdictions.contains(&entry.jurisdiction)) return EJurisdictionBlocked;
    // 5. Allowed matched (empty = unrestricted).
    if (!req.allowed_jurisdictions.is_empty() &&
        !req.allowed_jurisdictions.contains(&entry.jurisdiction)) {
        return EJurisdictionNotAllowed
    };
    // 6. Investor class sufficient.
    if (entry.investor_class < req.min_investor_class) return EInvestorClassTooLow;
    0
}

/// §5.6 Assert that `addr` is the platform_admin (global root tier).
fun assert_platform_admin(registry: &KycRegistry, addr: address) {
    assert!(registry.platform_admin == addr, ENotPlatformAdmin);
}

/// §5.6 Assert that the issuer is registered and `addr` is its current admin (institution tier).
fun assert_issuer_admin(registry: &KycRegistry, issuer_id: u64, addr: address) {
    assert!(registry.issuers.contains(issuer_id), EIssuerNotRegistered);
    assert!(registry.issuers.borrow(issuer_id).admin == addr, ENotIssuerAdmin);
}

/// §5.6 Resolve an ACTIVE operator address to its issuer_id (attest / renew / rebind paths).
/// Aborts EOperatorNotRegistered (unknown) / EOperatorInactive (deactivated). The issuer's own
/// active status is checked separately by the caller (attest/renew/rebind require it; revoke/unbind
/// do not).
fun resolve_active_operator(registry: &KycRegistry, addr: address): u64 {
    assert!(registry.operators.contains(addr), EOperatorNotRegistered);
    let info = registry.operators.borrow(addr);
    assert!(info.active, EOperatorInactive);
    info.issuer_id
}

/// §5.6 Assert `addr` is a registered ACTIVE operator (revoke / unbind risk-reduction paths;
/// the operator's issuer need not be active).
fun assert_active_operator_registered(registry: &KycRegistry, addr: address) {
    assert!(registry.operators.contains(addr), EOperatorNotRegistered);
    assert!(registry.operators.borrow(addr).active, EOperatorInactive);
}

/// Attestation core: write entry + maintain identity address set (limit 8, D9) + mint KycSbt.
/// `issuer_id` is the attributed institution; `operator` is the acting operator (recorded in the event).
fun attest_internal(
    registry: &mut KycRegistry,
    issuer_id: u64,
    operator: address,
    addr: address,
    identity_id: vector<u8>,
    jurisdiction: u16,
    investor_class: u8,
    expires_at: u64,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    // Existing entry: only allowed to overwrite a revoked one (re-KYC); remove from old identity set if identity changes.
    if (registry.entries.contains(addr)) {
        let KycEntry { identity_id: old_identity, revoked, .. } = registry.entries.remove(addr);
        assert!(revoked, EAddressAlreadyAttested);
        if (old_identity != identity_id) {
            remove_identity_address(registry, old_identity, addr);
        };
    };
    // Identity address set maintenance: dedup-append, limit 8 (D9).
    if (!registry.identities.contains(identity_id)) {
        registry.identities.add(identity_id, vector[addr]);
    } else {
        let addrs = registry.identities.borrow_mut(identity_id);
        if (!addrs.contains(&addr)) {
            assert!(addrs.length() < MAX_ADDRESSES_PER_IDENTITY, ETooManyAddresses);
            addrs.push_back(addr);
        };
    };
    let timestamp_ms = clock.timestamp_ms();
    let sbt = KycSbt { id: object::new(ctx), identity_id, issuer_id, issued_at: timestamp_ms };
    let sbt_id = object::id(&sbt);
    registry.entries.add(addr, KycEntry {
        identity_id,
        jurisdiction,
        investor_class,
        expires_at,
        issuer_id,
        revoked: false,
        sbt_id,
    });
    // Soulbound: KycSbt has no store ability; the module provides no transfer entry point —
    // once issued it cannot be moved.
    transfer::transfer(sbt, addr);
    event::emit(KycAttested {
        addr,
        identity_id,
        issuer_id,
        operator,
        jurisdiction,
        investor_class,
        expires_at,
        sbt_id,
        timestamp_ms,
    });
}

/// Renewal core: update expires_at. A revoked entry cannot be renewed (EEntryRevoked;
/// re-KYC required). Caller guarantees entry exists and operator/platform authorization has been
/// checked. `operator` is the acting address (operator or platform_admin), recorded in the event.
fun renew_internal(
    registry: &mut KycRegistry,
    addr: address,
    new_expires_at: u64,
    operator: address,
    clock: &Clock,
) {
    let entry = registry.entries.borrow_mut(addr);
    assert!(!entry.revoked, EEntryRevoked);
    entry.expires_at = new_expires_at;
    event::emit(KycRenewed {
        addr,
        identity_id: entry.identity_id,
        new_expires_at,
        operator,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// Revocation core: set revoked (takes effect immediately across the entire platform).
/// Duplicate revocation aborts (EEntryRevoked). `by` is the acting address (operator or
/// platform_admin), recorded in the event for accountability.
/// Address is retained in the identity's address set (quota aggregate record, §5.4); use unbind to remove.
fun revoke_internal(registry: &mut KycRegistry, addr: address, by: address, clock: &Clock) {
    assert!(registry.entries.contains(addr), EEntryNotFound);
    let entry = registry.entries.borrow_mut(addr);
    assert!(!entry.revoked, EEntryRevoked);
    entry.revoked = true;
    event::emit(KycRevoked {
        addr,
        identity_id: entry.identity_id,
        by,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// Unbind core: entry must exist and be revoked; delete the entry and remove from the identity's address set.
fun unbind_internal(registry: &mut KycRegistry, addr: address, clock: &Clock) {
    assert!(registry.entries.contains(addr), EEntryNotFound);
    assert!(registry.entries.borrow(addr).revoked, EEntryNotRevoked);
    let KycEntry { identity_id, .. } = registry.entries.remove(addr);
    remove_identity_address(registry, identity_id, addr);
    event::emit(AddressUnbound { identity_id, addr, timestamp_ms: clock.timestamp_ms() });
}

/// Remove an address from the identity's address set; delete the entire record if the set becomes empty.
/// Caller guarantees the address is in the set (entry exists implies address is in its identity's address set).
fun remove_identity_address(registry: &mut KycRegistry, identity_id: vector<u8>, addr: address) {
    let addrs = registry.identities.borrow_mut(identity_id);
    let (found, idx) = addrs.index_of(&addr);
    assert!(found, EInternalInvariant);
    addrs.swap_remove(idx);
    if (addrs.is_empty()) {
        registry.identities.remove(identity_id).destroy_empty();
    };
}

// === Test Support ===

#[test_only]
/// Test helper: drives `init` to set up the platform singleton (consistent with the stakers::init_for_testing pattern).
/// After calling, KycRegistry is shared and `platform_admin` is the sender — tests use
/// test_scenario's take_shared<KycRegistry> to retrieve it (no cap to take; authority is the sender address).
public fun init_for_testing(ctx: &mut TxContext) {
    init(ctx);
}

#[test_only]
/// Test helper: address limit per identity (D9).
public fun max_addresses_per_identity(): u64 { MAX_ADDRESSES_PER_IDENTITY }
