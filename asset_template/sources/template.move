/// Browser-patchable regulated-asset template.
///
/// Compiled once to bytecode, then patched per-asset:
///   - the named constants below are rewritten via `update_constants`
///     (matched by their placeholder BCS value + SignatureToken type), and
///   - the `TEMPLATE` OTW struct + `template` module name are rewritten via
///     `update_identifiers` so every published asset gets a unique type.
///
/// The init calls `lockstream::issuance::create_asset`, which at publish time
/// creates & shares ComplianceRegistry<TEMPLATE>, RightsLedger<TEMPLATE> and
/// TokenPolicy<TEMPLATE>, granting all roles to the publisher (ctx.sender()).
///
/// min_investor_class is set to 255 (fail-closed): no one is eligible until the
/// issuer relaxes the Requirement via `set_requirement` in a follow-up tx.
module asset_template::template;

use lockstream::issuance;
use lockstream::kyc;

// Placeholder constants. Values are intentionally distinctive so the bytecode
// patcher can match them unambiguously. Do NOT reuse these values elsewhere.
const DECIMALS: u8 = 111;
const SYMBOL: vector<u8> = b"SYMBOL_PLACEHOLDER";
const NAME: vector<u8> = b"NAME_PLACEHOLDER";
const DESCRIPTION: vector<u8> = b"DESCRIPTION_PLACEHOLDER";
const ICON_URL: vector<u8> = b"ICON_URL_PLACEHOLDER";
/// §3 Initial direct Token→Coin switch threaded into create_asset. Defaults to false (adapter-only
/// unwrap); set it per-asset at publish to open holder self-unwrap from creation. Regardless of the
/// initial value, the Guardian can flip it later via compliance_registry::enable_direct_to_coin /
/// disable_direct_to_coin, so an asset published with the default can still opt in afterwards.
const DIRECT_TO_COIN_ENABLED: bool = false;

public struct TEMPLATE has drop {}

fun init(otw: TEMPLATE, ctx: &mut TxContext) {
    issuance::create_asset(
        otw,
        DECIMALS,
        SYMBOL,
        NAME,
        DESCRIPTION,
        ICON_URL,
        kyc::new_requirement(vector[], vector[], 255),
        DIRECT_TO_COIN_ENABLED,
        ctx,
    );
}
