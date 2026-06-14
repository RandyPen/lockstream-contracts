/// Restricted-asset OTW (smoke-test only): module name uppercased to match + drop-only = valid OTW shape,
/// instantiated via sui::test_utils::create_one_time_witness.
#[test_only]
module lockstream_adapters::smoke_asset {
    public struct SMOKE_ASSET has drop {}
}

/// Critical verification for Phase 2 validity: cross-package witness authorization smoke tests.
///
/// Verification chain (all via lockstream main-package public interfaces, zero Phase 1 changes):
/// 1. This package defines a test witness (SmokeAdapter, defining package = this package);
/// 2. Platform-admin registers that witness cross-package via
///    lockstream::regulated_registry::register_official_adapter (TypeName via with_defining_ids,
///    ADR-015); this is the §3 global official-adapter set (default-on for all regulated assets).
/// 3. lockstream::issuance::create_asset creates a real asset + compliance_registry::mint
///    issues to a KYC user;
/// 4. Using that witness, token::to_coin → rules::verify_to_coin →
///    confirm_request yields a Coin<T> (§3 rights-gate exit allows the adapter through);
/// 5. token::from_coin → rules::verify_from_coin → confirm_request returns a Token
///    (rights-gate entry), with the ledger reconciled throughout.
///
/// Supplementary verification: real adapter witness types (deepbook_adapter::DeepBookAdapter, etc.)
/// can likewise be registered/deregistered by the platform-admin in the global official set
/// (witness values can only be instantiated by the adapter module itself; the authorization table
/// matches on type only); unauthorized witnesses (absent from official set, no per-asset override)
/// are rejected by rules with error 5005.
#[test_only]
module lockstream_adapters::witness_smoke_tests {
    use std::type_name;
    use sui::clock::{Self, Clock};
    use sui::coin::Coin;
    use sui::deny_list::{Self, DenyList};
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::{Self, Token, TokenPolicy};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::regulated_registry::{Self, RegulatedAssetRegistry};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::rules;
    use lockstream_adapters::clmm_adapter::ClmmAdapter;
    use lockstream_adapters::deepbook_adapter::DeepBookAdapter;
    use lockstream_adapters::dlmm_adapter::DlmmAdapter;
    use lockstream_adapters::smoke_asset::SMOKE_ASSET;

    /// Deployer = initial Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    /// KYC-verified user
    const ALICE: address = @0xA1;

    const HK: u16 = 344;
    const EXPIRES: u64 = 1_000_000_000;

    /// Test witness for this package (no public constructor; minimal sample for cross-package registration).
    public struct SmokeAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): KycRegistry + RegulatedAssetRegistry singletons + create_asset (cross-package
    /// call to issuance); tx2 (@0x0): DenyList singleton; tx3 (ADMIN): register issuer + attest ALICE.
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (ComplianceRegistry<SMOKE_ASSET>, RightsLedger<SMOKE_ASSET>, KycRegistry, TokenPolicy<SMOKE_ASSET>, RegulatedAssetRegistry) {
        kyc::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<SMOKE_ASSET>(),
            0,
            b"SMK",
            b"Smoke Asset",
            b"phase 2 witness smoke test asset",
            b"https://example.com/icon.svg",
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );

        s.next_tx(@0x0);
        deny_list::create_for_testing(s.ctx());

        s.next_tx(ADMIN);
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 1, EXPIRES, clock, s.ctx());

        let registry = s.take_shared<ComplianceRegistry<SMOKE_ASSET>>();
        let ledger = s.take_shared<RightsLedger<SMOKE_ASSET>>();
        let policy = s.take_shared<TokenPolicy<SMOKE_ASSET>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        (registry, ledger, kyc_reg, policy, regulated)
    }

    fun teardown(
        registry: ComplianceRegistry<SMOKE_ASSET>,
        ledger: RightsLedger<SMOKE_ASSET>,
        kyc_reg: KycRegistry,
        policy: TokenPolicy<SMOKE_ASSET>,
        regulated: RegulatedAssetRegistry,
    ) {
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(policy);
        ts::return_shared(regulated);
    }

    /// Issuer mint (cr::mint cross-package call; DenyList suspension flag + KYC eligibility self-checked).
    fun mint_to(
        s: &mut Scenario,
        registry: &mut ComplianceRegistry<SMOKE_ASSET>,
        ledger: &mut RightsLedger<SMOKE_ASSET>,
        kyc_reg: &KycRegistry,
        clock: &Clock,
        recipient: address,
        amount: u64,
    ) {
        s.next_tx(ADMIN);
        let dl = s.take_shared<DenyList>();
        cr::mint(registry, ledger, kyc_reg, &dl, amount, recipient, clock, s.ctx());
        ts::return_shared(dl);
    }

    // === Main path: authorize → real asset → to_coin → from_coin full cross-package reachability ===

    /// Phase 2 critical path end-to-end:
    /// Guardian registers this package's witness cross-package → mint real Token to KYC user →
    /// to_coin passes through via witness to obtain a Coin (ledger debit) → from_coin returns Token
    /// (ledger credit restored). Any cross-package unreachability causes this test to fail to compile or abort.
    #[test]
    fun cross_package_witness_to_coin_from_coin_roundtrip() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);

        // Platform-admin registers this package's witness in the global official-adapter set
        // (TypeName via with_defining_ids; replaces per-asset cr::authorize_adapter).
        s.next_tx(ADMIN);
        regulated_registry::register_official_adapter<SmokeAdapter>(&mut regulated, &clock, s.ctx());
        assert!(regulated_registry::is_official_adapter(
            &regulated,
            type_name::with_defining_ids<SmokeAdapter>(),
        ));

        // Mint real asset to KYC user (ledger credit)
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        assert!(rl::balance_of(&ledger, ALICE) == 1000);

        // to_coin: witness passed by value for authorization (only this module can instantiate SmokeAdapter)
        s.next_tx(ALICE);
        let mut token = s.take_from_sender<Token<SMOKE_ASSET>>();
        let part = token.split(400, s.ctx());
        let (coin, mut to_coin_request) = token::to_coin(part, s.ctx());
        rules::verify_to_coin(
            SmokeAdapter {},
            &policy,
            &registry,
            &regulated,
            &mut ledger,
            &kyc_reg,
            &mut to_coin_request,
            &clock,
            s.ctx(),
        );
        let (_action, _amount, _sender, _recipient) =
            token::confirm_request(&policy, to_coin_request, s.ctx());
        assert!(coin.value() == 400);
        assert!(rl::balance_of(&ledger, ALICE) == 600);
        assert!(rl::total_supply(&ledger) == 600);

        // from_coin: rights-gate inflow (completed within the same tx)
        let (token_back, mut from_coin_request) = token::from_coin(coin, s.ctx());
        rules::verify_from_coin(
            &policy,
            &registry,
            &mut ledger,
            &kyc_reg,
            &mut from_coin_request,
            &clock,
            s.ctx(),
        );
        let (_action2, _amount2, _sender2, _recipient2) =
            token::confirm_request(&policy, from_coin_request, s.ctx());
        assert!(token_back.value() == 400);
        assert!(rl::balance_of(&ledger, ALICE) == 1000);
        assert!(rl::total_supply(&ledger) == 1000);

        token.keep(s.ctx());
        token_back.keep(s.ctx());
        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Supplementary verification 1: cross-package registration/revocation of real adapter witness types ===

    /// Three real adapter witnesses (values cannot be instantiated outside their modules;
    /// the authorization table matches on TypeName only)
    /// can all be registered and revoked by the Guardian cross-package.
    #[test]
    fun real_adapter_witness_types_registrable() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);

        // Platform-admin registers all three real adapter witnesses in the global official set.
        // Witness values cannot be instantiated outside their modules; the authorization table
        // matches on TypeName only — cross-package registration is fully reachable.
        s.next_tx(ADMIN);
        regulated_registry::register_official_adapter<DeepBookAdapter>(&mut regulated, &clock, s.ctx());
        regulated_registry::register_official_adapter<ClmmAdapter>(&mut regulated, &clock, s.ctx());
        regulated_registry::register_official_adapter<DlmmAdapter>(&mut regulated, &clock, s.ctx());
        assert!(regulated_registry::is_official_adapter(
            &regulated,
            type_name::with_defining_ids<DeepBookAdapter>(),
        ));
        assert!(regulated_registry::is_official_adapter(
            &regulated,
            type_name::with_defining_ids<ClmmAdapter>(),
        ));
        assert!(regulated_registry::is_official_adapter(
            &regulated,
            type_name::with_defining_ids<DlmmAdapter>(),
        ));

        // Deregistration path (§11.2: deprecated/compromised adapters must be deregistrable
        // from the global set; per-asset deny_adapter overrides remain available for finer control).
        regulated_registry::deregister_official_adapter<DeepBookAdapter>(&mut regulated, &clock, s.ctx());
        assert!(!regulated_registry::is_official_adapter(
            &regulated,
            type_name::with_defining_ids<DeepBookAdapter>(),
        ));

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Supplementary verification 2: unauthorized witness is still rejected (5005, Phase 1 semantics unchanged cross-package) ===

    /// Calling to_coin without registering SmokeAdapter in the official set → rules 5005
    /// (no official adapter, no per-asset override = to_coin effectively fully closed;
    /// this semantic holds for cross-package calls too).
    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun unauthorized_witness_rejected_cross_package() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);
        // do not register SmokeAdapter as official → 5005 EAdapterNotAuthorized
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        s.next_tx(ALICE);
        let mut token = s.take_from_sender<Token<SMOKE_ASSET>>();
        let part = token.split(400, s.ctx());
        let (_coin, mut request): (Coin<SMOKE_ASSET>, _) = token::to_coin(part, s.ctx());
        rules::verify_to_coin(
            SmokeAdapter {},
            &policy,
            &registry,
            &regulated,
            &mut ledger,
            &kyc_reg,
            &mut request,
            &clock,
            s.ctx(),
        );
        abort 0
    }
}
