/// Testnet test regulated asset Y. See asset_x for the pattern; Y exists so we
/// can exercise the dual-regulated pool shape (X/Y) in addition to single-
/// regulated (X/SUI). Open requirement, native issuance mode.
module test_assets::asset_y;

use lockstream::issuance;
use lockstream::kyc;
use lockstream::compliance_registry;

public struct ASSET_Y has drop {}

fun init(otw: ASSET_Y, ctx: &mut TxContext) {
    issuance::create_asset(
        otw,
        9,
        b"ASSETY",
        b"Test Asset Y",
        b"Lockstream testnet regulated test asset Y",
        b"",
        compliance_registry::mode_native(),
        kyc::new_requirement(vector[], vector[], 0),
        ctx,
    );
}
