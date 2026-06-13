/// Testnet test regulated asset X. The one-time witness + init call
/// `lockstream::issuance::create_asset`, which (at publish) creates and shares
/// ComplianceRegistry<ASSET_X>, RightsLedger<ASSET_X> and TokenPolicy<ASSET_X>,
/// granting all roles to the publisher (ctx.sender()).
///
/// Open requirement: no blocked/allowed jurisdictions and min investor class 0,
/// so any KYC'd address can transact (KYC itself is still enforced by the
/// TokenPolicy rules). Native issuance mode.
module test_assets::asset_x;

use lockstream::issuance;
use lockstream::kyc;
use lockstream::compliance_registry;

public struct ASSET_X has drop {}

fun init(otw: ASSET_X, ctx: &mut TxContext) {
    issuance::create_asset(
        otw,
        9,
        b"ASSETX",
        b"Test Asset X",
        b"Lockstream testnet regulated test asset X",
        b"",
        compliance_registry::mode_native(),
        kyc::new_requirement(vector[], vector[], 0),
        ctx,
    );
}
