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
use sui::event;
use sui::table::{Self, Table};
use lockstream::compliance_registry::ComplianceRegistry;

// === Object model ===

/// Global append-only directory of lockstream-issued regulated asset types (shared singleton).
/// Keyed by `type_name::with_defining_ids<T>()` (the package-wide TypeName convention; see the
/// per-asset registries). The value is always `true` — membership is the signal; the bool keeps
/// the storage shape uniform and leaves room for a richer per-asset record in a later phase.
public struct RegulatedAssetRegistry has key {
    id: UID,
    assets: Table<TypeName, bool>,
}

// === Events ===

/// Emitted once, the first time an asset type is recorded (idempotent re-registration emits
/// nothing). `registrar` is the permissionless caller who supplied the ComplianceRegistry proof.
public struct RegulatedAssetRegistered has copy, drop {
    asset: TypeName,
    registrar: address,
}

// === Init (shared singleton) ===

/// Create and share the global directory singleton.
fun init(ctx: &mut TxContext) {
    let registry = RegulatedAssetRegistry {
        id: object::new(ctx),
        assets: table::new(ctx),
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

// === Views ===

/// Whether an asset type is recorded as a lockstream-regulated security (the lookup adapters
/// consult in Phase 2). Callers obtain the key via `type_name::with_defining_ids<T>()`.
public fun is_regulated(registry: &RegulatedAssetRegistry, asset: TypeName): bool {
    registry.assets.contains(asset)
}

// === Test scaffolding ===

/// Test helper: drives `init` to set up the shared directory singleton (consistent with the
/// kyc::init_for_testing pattern).
#[test_only]
public fun init_for_testing(ctx: &mut TxContext) {
    init(ctx);
}
