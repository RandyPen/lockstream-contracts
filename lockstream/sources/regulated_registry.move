/// Global RegulatedAssetRegistry: an append-only, package-wide directory recording which
/// asset types are lockstream-issued regulated securities (Phase 1 of the ADP-M2 / ADP-H1 fix).
///
/// - Motivation: adapters need a way to ask "is asset T a lockstream-regulated security?" so
///   they can refuse to emit it as a bare Coin on unrestricted / single-sided paths
///   (the adapter consultation is Phase 2; this module only provides the directory).
///   The existing registries are per-asset (one ComplianceRegistry<T> / RightsLedger<T> per
///   asset); there is no global asset directory today — this module is that directory.
/// - Registration is permissionless but proof-gated: the caller must pass
///   `&ComplianceRegistry<T>`, which only exists if T was genuinely issued via
///   issuance::create_asset, so only real regulated assets can ever be recorded. There is no
///   admin cap — the proof is the gate, so anyone (issuer, ops, a bot) may register or backstop
///   a forgotten asset.
/// - Monotonic / append-only: registration only ever adds. There is deliberately no
///   `unregister` in Phase 1 — append-only is the safe direction (an asset that was once a
///   regulated security stays recorded as one; the directory never silently loses an entry).
/// - Idempotent: re-registering an already-recorded asset is a no-op (no event, no abort), so
///   a backstop registration is always safe to retry.
module lockstream::regulated_registry;

use std::type_name::{Self, TypeName};
use sui::clock::Clock;
use sui::event;
use sui::table::{Self, Table};
use sui::vec_set::{Self, VecSet};
use lockstream::compliance_registry::ComplianceRegistry;

// === Error codes (2200 range; distinct from compliance_registry's 2000 range) ===

/// Caller is not the platform_admin (official-adapter set management is platform-governed)
const ENotPlatformAdmin: u64 = 2200;
/// No pending platform_admin nomination (on accept / cancel)
const ENoPendingTransfer: u64 = 2201;
/// Caller is not the nominated platform_admin recipient
const ENotPendingHolder: u64 = 2202;

// === Object model ===

/// Global append-only directory of lockstream-issued regulated asset types (shared singleton).
/// Keyed by `type_name::with_defining_ids<T>()` (the package-wide TypeName convention; see the
/// per-asset registries). The value is always `true` — membership is the signal; the bool keeps
/// the storage shape uniform and leaves room for a richer per-asset record in a later phase.
public struct RegulatedAssetRegistry has key {
    id: UID,
    assets: Table<TypeName, bool>,
    /// Platform governance address (multisig in production). Governs the official-adapter set;
    /// transferred via a propose/accept two-step protocol mirroring compliance_registry's role
    /// transfers (a one-step mis-transfer would permanently lose control of the official set).
    platform_admin: address,
    /// Pending recipient for the platform_admin two-step transfer (None = no nomination).
    pending_platform_admin: Option<address>,
    /// §3 Global set of official DeFi adapter witnesses (DeepBook / Cetus CLMM / Cetus DLMM,
    /// extensible). Default-on for every restricted asset: rules::verify_to_coin admits an
    /// official adapter for any asset lacking a per-asset override. Populated once by the
    /// platform after the adapters package deploys (core cannot name the adapter witness types —
    /// circular dep + no string→TypeName), and extended as new trusted adapters ship.
    official_adapters: VecSet<TypeName>,
}

// === Events ===

/// Emitted once, the first time an asset type is recorded (idempotent re-registration emits
/// nothing). `registrar` is the permissionless caller who supplied the ComplianceRegistry proof.
public struct RegulatedAssetRegistered has copy, drop {
    asset: TypeName,
    registrar: address,
}

/// §3 Emitted when an adapter witness is added to the global official set (idempotent
/// re-registration emits nothing).
public struct OfficialAdapterRegistered has copy, drop {
    adapter: TypeName,
    timestamp_ms: u64,
}

/// §3 Emitted when an adapter witness is removed from the global official set (no-op removal of
/// an absent adapter emits nothing).
public struct OfficialAdapterDeregistered has copy, drop {
    adapter: TypeName,
    timestamp_ms: u64,
}

/// Platform_admin transfer nomination (step 1 of the two-step protocol; re-emitted on overwrite).
public struct PlatformAdminProposed has copy, drop {
    registry: ID,
    current_holder: address,
    proposed_holder: address,
    timestamp_ms: u64,
}

/// Platform_admin transfer nomination cancelled (current holder withdraws before accept).
public struct PlatformAdminCancelled has copy, drop {
    registry: ID,
    current_holder: address,
    cancelled_holder: address,
    timestamp_ms: u64,
}

/// Platform_admin transfer takes effect (step 2: nominated address accepts).
public struct PlatformAdminTransferred has copy, drop {
    registry: ID,
    old_holder: address,
    new_holder: address,
    timestamp_ms: u64,
}

// === Init (shared singleton) ===

/// Create and share the global directory singleton. The deployer becomes the initial
/// platform_admin (governs the official-adapter set); the official set starts empty and is
/// populated once after the adapters package deploys.
fun init(ctx: &mut TxContext) {
    let registry = RegulatedAssetRegistry {
        id: object::new(ctx),
        assets: table::new(ctx),
        platform_admin: ctx.sender(),
        pending_platform_admin: option::none(),
        official_adapters: vec_set::empty(),
    };
    transfer::share_object(registry);
}

// === Registration (permissionless, proof-gated, append-only, idempotent) ===

/// Record T as a lockstream-regulated asset. Permissionless but proof-gated: the
/// `&ComplianceRegistry<T>` proves T is a genuine lockstream-issued regulated asset (the type
/// can only be instantiated through issuance::create_asset). Append-only and idempotent —
/// re-registering an already-recorded asset is a no-op (no event, no abort), so a forgotten
/// asset can always be backstopped and the call is safe to retry.
public fun register_regulated_asset<T>(
    registry: &mut RegulatedAssetRegistry,
    _proof: &ComplianceRegistry<T>,
    ctx: &TxContext,
) {
    let asset = type_name::with_defining_ids<T>();
    if (!registry.assets.contains(asset)) {
        registry.assets.add(asset, true);
        event::emit(RegulatedAssetRegistered { asset, registrar: ctx.sender() });
    }
    // idempotent: re-registering an already-recorded asset is a no-op (no event, no abort)
}

// === Official adapter set (platform-gated, §3 global default for the to_coin gate) ===
//
// The official set is the global default for rules::verify_to_coin: an official adapter is
// usable by every restricted asset with no per-asset setup (default-on). Management is
// platform-governed (multisig in production) because admitting an adapter trusts it to respect
// INV-7 (return Token, not leak the regulated Coin); it is NOT permissionless. Both entry points
// are idempotent: registering an already-present adapter / deregistering an absent one is a no-op
// (no event, no abort), so a backstop call is always safe to retry.

/// §3 Add adapter witness W to the global official set (default-on for all restricted assets).
/// Platform-gated. Idempotent: no-op if already present.
public fun register_official_adapter<W: drop>(
    reg: &mut RegulatedAssetRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == reg.platform_admin, ENotPlatformAdmin);
    let adapter = type_name::with_defining_ids<W>();
    if (!reg.official_adapters.contains(&adapter)) {
        reg.official_adapters.insert(adapter);
        event::emit(OfficialAdapterRegistered { adapter, timestamp_ms: clock.timestamp_ms() });
    }
    // idempotent: re-registering an already-present official adapter is a no-op (no event, no abort)
}

/// §3 Remove adapter witness W from the global official set (deprecated / compromised adapter).
/// Platform-gated. Idempotent: no-op if absent. Per-asset `allow_adapter` overrides still win, so
/// removal here only changes the default for assets without an explicit override.
public fun deregister_official_adapter<W: drop>(
    reg: &mut RegulatedAssetRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == reg.platform_admin, ENotPlatformAdmin);
    let adapter = type_name::with_defining_ids<W>();
    if (reg.official_adapters.contains(&adapter)) {
        reg.official_adapters.remove(&adapter);
        event::emit(OfficialAdapterDeregistered { adapter, timestamp_ms: clock.timestamp_ms() });
    }
    // idempotent: removing an absent official adapter is a no-op (no event, no abort)
}

// === Platform admin transfer (propose/accept two-step, mirrors compliance_registry roles) ===
//
// One-step transfer is removed: a mis-transfer address would permanently revoke control of the
// official-adapter set. Under the two-step protocol a transfer only takes effect after the
// recipient accepts; before accept the current admin's authority is unchanged and they may cancel
// or overwrite the nomination (latest takes precedence).

/// Nominate a recipient for the platform_admin role (current admin only; overwriting).
public fun propose_platform_admin(
    reg: &mut RegulatedAssetRegistry,
    new_holder: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == reg.platform_admin, ENotPlatformAdmin);
    reg.pending_platform_admin = option::some(new_holder);
    event::emit(PlatformAdminProposed {
        registry: object::id(reg),
        current_holder: reg.platform_admin,
        proposed_holder: new_holder,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// Cancel the platform_admin nomination (current admin only; aborts if no pending nomination).
public fun cancel_platform_admin_proposal(
    reg: &mut RegulatedAssetRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == reg.platform_admin, ENotPlatformAdmin);
    assert!(reg.pending_platform_admin.is_some(), ENoPendingTransfer);
    let cancelled_holder = reg.pending_platform_admin.extract();
    event::emit(PlatformAdminCancelled {
        registry: object::id(reg),
        current_holder: reg.platform_admin,
        cancelled_holder,
        timestamp_ms: clock.timestamp_ms(),
    });
}

/// Accept the platform_admin role (nominated address only; clears the nomination on taking effect).
public fun accept_platform_admin(
    reg: &mut RegulatedAssetRegistry,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(reg.pending_platform_admin.is_some(), ENoPendingTransfer);
    assert!(reg.pending_platform_admin.contains(&ctx.sender()), ENotPendingHolder);
    let old_holder = reg.platform_admin;
    reg.platform_admin = reg.pending_platform_admin.extract();
    event::emit(PlatformAdminTransferred {
        registry: object::id(reg),
        old_holder,
        new_holder: reg.platform_admin,
        timestamp_ms: clock.timestamp_ms(),
    });
}

// === Views ===

/// Whether an asset type is recorded as a lockstream-regulated security (the lookup adapters
/// consult in Phase 2). Callers obtain the key via `type_name::with_defining_ids<T>()`.
public fun is_regulated(registry: &RegulatedAssetRegistry, asset: TypeName): bool {
    registry.assets.contains(asset)
}

/// §3 Whether an adapter witness is in the global official set (the default consulted by
/// rules::verify_to_coin when an asset has no per-asset override). Key via
/// `type_name::with_defining_ids<W>()`.
public fun is_official_adapter(reg: &RegulatedAssetRegistry, adapter: TypeName): bool {
    reg.official_adapters.contains(&adapter)
}

/// Current platform_admin address.
public fun platform_admin(reg: &RegulatedAssetRegistry): address {
    reg.platform_admin
}

/// Pending recipient for the platform_admin role (two-step protocol; None = no nomination).
public fun pending_platform_admin(reg: &RegulatedAssetRegistry): Option<address> {
    reg.pending_platform_admin
}

// === Test scaffolding ===

/// Test helper: drives `init` to set up the shared directory singleton (consistent with the
/// kyc::init_for_testing pattern).
#[test_only]
public fun init_for_testing(ctx: &mut TxContext) {
    init(ctx);
}
