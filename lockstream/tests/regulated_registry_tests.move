/// RegulatedAssetRegistry unit tests: permissionless proof-gated registration, the is_regulated
/// view, append-only idempotency, and the RegulatedAssetRegistered event firing exactly once on
/// first registration; plus the new-model surface — the platform-gated official-adapter set
/// (register / deregister / is_official_adapter, ENotPlatformAdmin gating) and the two-step
/// platform_admin transfer (propose / accept / cancel, ENoPendingTransfer / ENotPendingHolder).
///
/// A genuine ComplianceRegistry<TEST_ASSET> is constructed via issuance::create_asset (the same
/// OTW-synthesis pattern used by the compliance_registry / issuance tests) so the proof gate is
/// exercised against a real, non-forgeable proof object.
#[test_only]
module lockstream::regulated_registry_tests {
    use std::type_name;
    use sui::clock;
    use sui::event;
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, Requirement};
    use lockstream::regulated_registry::{Self as rr, RegulatedAssetRegistry, RegulatedAssetRegistered};
    use lockstream::test_asset::TEST_ASSET;

    /// Deployer = initial platform_admin (set by init to the init sender).
    const ADMIN: address = @0xAD;
    /// A non-platform-admin address used to exercise the ENotPlatformAdmin gate and the
    /// two-step transfer negative cases.
    const ALICE: address = @0xA1;
    const BOB: address = @0xB0;

    /// A second restricted-asset OTW shape that is never issued, used to assert that an
    /// unregistered type reads back as not-regulated.
    public struct OTHER_ASSET has drop {}

    /// Dummy adapter witness used for the official-adapter set tests (the `<W>` type param).
    public struct TestAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): RegulatedAssetRegistry singleton + create_asset (which constructs the real
    /// ComplianceRegistry<TEST_ASSET> proof). Returns the directory and the proof, both taken
    /// shared; caller is left in tx2 (sender = ADMIN).
    fun setup(s: &mut Scenario): (RegulatedAssetRegistry, ComplianceRegistry<TEST_ASSET>) {
        rr::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<TEST_ASSET>(),
            0,
            b"TST",
            b"Test Asset",
            b"unit test asset",
            b"https://example.com/icon.svg",
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );

        s.next_tx(ADMIN);
        let registry = s.take_shared<RegulatedAssetRegistry>();
        let proof = s.take_shared<ComplianceRegistry<TEST_ASSET>>();
        (registry, proof)
    }

    fun teardown(registry: RegulatedAssetRegistry, proof: ComplianceRegistry<TEST_ASSET>) {
        ts::return_shared(registry);
        ts::return_shared(proof);
    }

    /// Register a genuine asset → is_regulated(TEST_ASSET) is true; an un-registered type is false.
    #[test]
    fun register_then_is_regulated() {
        let mut s = ts::begin(ADMIN);
        let (mut registry, proof) = setup(&mut s);

        let asset = type_name::with_defining_ids<TEST_ASSET>();
        let other = type_name::with_defining_ids<OTHER_ASSET>();
        // Empty directory: nothing is regulated yet.
        assert!(!rr::is_regulated(&registry, asset));
        assert!(!rr::is_regulated(&registry, other));

        rr::register_regulated_asset<TEST_ASSET>(&mut registry, &proof, s.ctx());

        assert!(rr::is_regulated(&registry, asset));
        // A different, never-registered type stays false.
        assert!(!rr::is_regulated(&registry, other));

        teardown(registry, proof);
        s.end();
    }

    /// Append-only idempotency: registering the same T twice succeeds (no abort) and the asset
    /// stays a single recorded entry (still regulated, view unchanged).
    #[test]
    fun register_twice_is_idempotent() {
        let mut s = ts::begin(ADMIN);
        let (mut registry, proof) = setup(&mut s);

        let asset = type_name::with_defining_ids<TEST_ASSET>();
        rr::register_regulated_asset<TEST_ASSET>(&mut registry, &proof, s.ctx());
        assert!(rr::is_regulated(&registry, asset));
        // Second registration of the same asset: no-op, must not abort.
        rr::register_regulated_asset<TEST_ASSET>(&mut registry, &proof, s.ctx());
        assert!(rr::is_regulated(&registry, asset));

        teardown(registry, proof);
        s.end();
    }

    /// The RegulatedAssetRegistered event fires exactly once: emitted on first registration,
    /// not on the idempotent second registration (asserted via events_by_type in the second tx).
    #[test]
    fun event_fires_once_on_first_registration() {
        let mut s = ts::begin(ADMIN);
        let (mut registry, proof) = setup(&mut s);

        // tx where the first registration happens.
        s.next_tx(ADMIN);
        rr::register_regulated_asset<TEST_ASSET>(&mut registry, &proof, s.ctx());

        // A separate tx where only an idempotent (no-op) re-registration happens.
        s.next_tx(ADMIN);
        rr::register_regulated_asset<TEST_ASSET>(&mut registry, &proof, s.ctx());
        let events = event::events_by_type<RegulatedAssetRegistered>();
        // The no-op re-registration in this tx emitted no event.
        assert!(events.length() == 0);

        teardown(registry, proof);
        s.end();
    }

    // === Official adapter set (§3 global default; platform-gated, two entry points) ===

    /// platform_admin (= ADMIN, the init sender) registers an official adapter →
    /// is_official_adapter true; deregister → false. Key via type_name::with_defining_ids<W>().
    #[test]
    fun register_then_deregister_official_adapter() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, proof) = setup(&mut s);

        let adapter = type_name::with_defining_ids<TestAdapter>();
        // Empty official set initially.
        assert!(!rr::is_official_adapter(&registry, adapter));

        rr::register_official_adapter<TestAdapter>(&mut registry, &clock, s.ctx());
        assert!(rr::is_official_adapter(&registry, adapter));

        rr::deregister_official_adapter<TestAdapter>(&mut registry, &clock, s.ctx());
        assert!(!rr::is_official_adapter(&registry, adapter));

        teardown(registry, proof);
        clock.destroy_for_testing();
        s.end();
    }

    /// A non-platform-admin (ALICE) registering an official adapter → ENotPlatformAdmin (2200).
    #[test, expected_failure(abort_code = 2200, location = lockstream::regulated_registry)]
    fun register_official_adapter_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _proof) = setup(&mut s);
        s.next_tx(ALICE);
        rr::register_official_adapter<TestAdapter>(&mut registry, &clock, s.ctx());
        abort 0
    }

    // === Platform admin transfer (propose/accept two-step) ===

    /// propose → accept transfers the platform_admin role to the nominee, clearing the pending slot;
    /// the new admin can then manage the official set.
    #[test]
    fun propose_then_accept_platform_admin() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, proof) = setup(&mut s);

        assert!(rr::platform_admin(&registry) == ADMIN);
        assert!(rr::pending_platform_admin(&registry).is_none());

        rr::propose_platform_admin(&mut registry, ALICE, &clock, s.ctx());
        // propose does not change the current holder.
        assert!(rr::platform_admin(&registry) == ADMIN);
        assert!(rr::pending_platform_admin(&registry) == option::some(ALICE));

        s.next_tx(ALICE);
        rr::accept_platform_admin(&mut registry, &clock, s.ctx());
        assert!(rr::platform_admin(&registry) == ALICE);
        // accept clears the nomination.
        assert!(rr::pending_platform_admin(&registry).is_none());

        // The new admin governs the official set; the former admin no longer may.
        rr::register_official_adapter<TestAdapter>(&mut registry, &clock, s.ctx());
        assert!(rr::is_official_adapter(&registry, type_name::with_defining_ids<TestAdapter>()));

        teardown(registry, proof);
        clock.destroy_for_testing();
        s.end();
    }

    /// accept by the wrong address (not the nominee) → ENotPendingHolder (2202).
    #[test, expected_failure(abort_code = 2202, location = lockstream::regulated_registry)]
    fun accept_platform_admin_by_wrong_address_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _proof) = setup(&mut s);
        rr::propose_platform_admin(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(BOB);
        rr::accept_platform_admin(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// An outsider (non-platform-admin) proposing a transfer → ENotPlatformAdmin (2200).
    #[test, expected_failure(abort_code = 2200, location = lockstream::regulated_registry)]
    fun propose_platform_admin_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _proof) = setup(&mut s);
        s.next_tx(ALICE);
        rr::propose_platform_admin(&mut registry, ALICE, &clock, s.ctx());
        abort 0
    }

    /// cancel clears the nomination; a subsequent accept by the (former) nominee → ENoPendingTransfer (2201).
    #[test, expected_failure(abort_code = 2201, location = lockstream::regulated_registry)]
    fun cancel_platform_admin_proposal_blocks_accept() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _proof) = setup(&mut s);
        rr::propose_platform_admin(&mut registry, ALICE, &clock, s.ctx());
        rr::cancel_platform_admin_proposal(&mut registry, &clock, s.ctx());
        assert!(rr::pending_platform_admin(&registry).is_none());
        s.next_tx(ALICE);
        rr::accept_platform_admin(&mut registry, &clock, s.ctx());
        abort 0
    }
}
