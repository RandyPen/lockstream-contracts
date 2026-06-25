/// §4 Issuance template (factory module): completes the full compliance wiring
/// for a restricted asset in a single transaction.
///
/// Flow (§4, migrated to the new coin_registry flow per ADR-014):
/// 1. coin_registry::new_currency_with_otw<T>
///    → CurrencyInitializer<T> + TreasuryCap<T>;
/// 2. make_regulated (allow_global_pause is always true, §10) → DenyCapV2<T>
///    (deny_list runtime check applies only to Coin<T>, not Token<T>; the two
///    layers are complementary, §3);
/// 3. finalize → MetadataCap<T> (Currency<T> is held by the framework
///    CoinRegistry; anyone may subsequently call finalize_registration to
///    promote it to a derived shared object);
/// 4. token::new_policy<T> → TokenPolicy<T> + TokenPolicyCap<T>;
/// 5. All four caps (Treasury / DenyV2 / TokenPolicy / Metadata) are injected
///    into ComplianceRegistry<T> (shared); the issuer no longer holds any cap
///    directly (ADR-002: otherwise confirm_with_policy_cap could bypass all
///    rules);
/// 6. Rules are mounted per the §3 table:
///    transfer → rules::KycTransferRule, to_coin → rules::AdapterToCoinRule,
///    from_coin → rules::KycFromCoinRule; spend is not allowed (must be
///    disabled in native mode, §11.2; the spend rule for custodial mappings
///    is added by the custodial module in a later phase, ADR-010);
/// 7. Create RightsLedger<T> (shared, §6) → share TokenPolicy.
///
/// Creation, rule mounting, and sharing are completed atomically in a single
/// transaction; there is no bare-transfer window where the policy is already
/// shared but rules are not yet fully mounted (§11.2).
///
/// On-chain events carry checkpoint timestamp information; AssetCreated does
/// not record a separate timestamp.
module lockstream::issuance;

use std::string;
use std::type_name::{Self, TypeName};
use sui::coin_registry;
use sui::event;
use sui::token;
use lockstream::compliance_registry;
use lockstream::kyc::Requirement;
use lockstream::rights_ledger;
use lockstream::rules::{KycTransferRule, KycFromCoinRule, AdapterToCoinRule};

// === Events ===

/// §4 Asset creation complete (full set of compliance objects in place).
/// On-chain events carry checkpoint timestamp information; no separate
/// timestamp is recorded.
public struct AssetCreated has copy, drop {
    /// ComplianceRegistry<T>
    registry: ID,
    /// TokenPolicy<T>
    policy: ID,
    /// RightsLedger<T>
    ledger: ID,
    /// MetadataCap<T> (injected into ComplianceRegistry; the currency
    /// metadata Currency<T> is held by the framework CoinRegistry, ADR-014)
    metadata_cap: ID,
    decimals: u8,
    symbol: vector<u8>,
    /// Coin type address (0x<pkg>::<module>::<TYPE>) of the regulated asset; the canonical CA
    /// for off-chain indexing.
    ca: TypeName,
}

// === Issuance entry point ===

/// §4 Create a restricted asset (must be called with the OTW inside the
/// module init of coin type T).
///
/// - Every asset is a custodial mapping (ADR-010): a depositary receipt for a
///   real-world security held 1:1 off-chain. Native issuance (the token being
///   the share itself) and synthetic assets are not supported;
/// - requirement: asset-level transfer admission parameters (§5.3, maintained
///   by KycAdmin thereafter);
/// - direct_to_coin_enabled: the initial §3 direct Token→Coin switch. `false`
///   keeps the default adapter-only unwrap stance (only authorized adapters may
///   turn Token<T> into bare Coin<T>); `true` opts this asset into holder
///   self-unwrap from creation. The Guardian can flip it later via
///   compliance_registry::enable_direct_to_coin / disable_direct_to_coin;
/// - Three roles (Issuer/KycAdmin/Guardian) are initially granted to the
///   transaction sender (§4);
/// - symbol/name/description/icon_url are UTF-8 byte strings (symbol must be
///   printable ASCII, enforced by coin_registry);
/// - The signature does not include shared objects unavailable in init (e.g.
///   &Clock), so this function can be called from the asset module's init.
public fun create_asset<T: drop>(
    otw: T,
    decimals: u8,
    symbol: vector<u8>,
    name: vector<u8>,
    description: vector<u8>,
    icon_url: vector<u8>,
    requirement: Requirement,
    direct_to_coin_enabled: bool,
    ctx: &mut TxContext,
) {
    // 1. New coin_registry flow (ADR-014): create currency
    let (mut initializer, treasury_cap) = coin_registry::new_currency_with_otw(
        otw,
        decimals,
        string::utf8(symbol),
        string::utf8(name),
        string::utf8(description),
        string::utf8(icon_url),
        ctx,
    );

    // 2. Regulated coin: allow_global_pause is always true (§10 retains global
    //    pause capability)
    let deny_cap = initializer.make_regulated(true, ctx);

    // 3. finalize: Currency<T> is handed to the framework; MetadataCap<T> is
    //    returned
    let metadata_cap = initializer.finalize(ctx);
    let metadata_cap_id = object::id(&metadata_cap);

    // 4. Closed-Loop Token policy
    let (mut policy, policy_cap) = token::new_policy(&treasury_cap, ctx);

    // 5. Mount rules per the §3 table (spend is not allowed; the action is
    //    disabled in native mode)
    token::add_rule_for_action<T, KycTransferRule>(
        &mut policy,
        &policy_cap,
        token::transfer_action(),
        ctx,
    );
    token::add_rule_for_action<T, AdapterToCoinRule>(
        &mut policy,
        &policy_cap,
        token::to_coin_action(),
        ctx,
    );
    token::add_rule_for_action<T, KycFromCoinRule>(
        &mut policy,
        &policy_cap,
        token::from_coin_action(),
        ctx,
    );

    // 6. Inject all four caps into ComplianceRegistry (ADR-002/014: the issuer
    //    no longer holds any cap directly); three roles are initially granted
    //    to the transaction sender
    let registry_id = compliance_registry::create(
        treasury_cap,
        deny_cap,
        policy_cap,
        metadata_cap,
        decimals,
        requirement,
        direct_to_coin_enabled,
        ctx.sender(),
        ctx,
    );

    // 7. RightsLedger (§6) + share policy
    let ledger_id = rights_ledger::create<T>(ctx);
    let policy_id = object::id(&policy);
    token::share_policy(policy);

    event::emit(AssetCreated {
        registry: registry_id,
        policy: policy_id,
        ledger: ledger_id,
        metadata_cap: metadata_cap_id,
        decimals,
        symbol,
        ca: type_name::with_defining_ids<T>(),
    });
}
