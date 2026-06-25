/// §4 ComplianceRegistry unit tests: role ACL positive and negative cases, freeze table,
/// lockup table and locked amounts, mint/burn (including recipient validation),
/// deny_list and global pause, per-asset adapter overrides (allow/deny), force reissue (ADR-009,
/// lockup tranches migrated with balance).
///
/// INV-6 (cap non-escapability) is a signature-level audit item; see the issuance_tests module header.
#[test_only]
module lockstream::compliance_registry_tests {
    use std::type_name;
    use sui::clock::{Self, Clock};
    use sui::coin;
    use sui::deny_list::{Self, DenyList};
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::{Self as token, Token};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::test_asset::TEST_ASSET;

    /// Deployer = initial Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    const ALICE: address = @0xA1;
    const BOB: address = @0xB0;
    /// Address without KYC
    const CAROL: address = @0xCA;

    const HK: u16 = 344;
    const EXPIRES: u64 = 1_000_000_000;

    /// Adapter witnesses (used for the per-asset to_coin override tests)
    public struct TestAdapter has drop {}
    public struct OtherAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): KycRegistry singleton + create_asset; tx2 (@0x0): DenyList
    /// singleton (framework asserts system-address creation, used for mint/burn pause-bit checks);
    /// tx3 (ADMIN): register issuer, attest ADMIN/ALICE/BOB (CAROL is not KYC'd),
    /// take four shared objects. Caller is left in tx3 (sender = ADMIN) upon return.
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (ComplianceRegistry<TEST_ASSET>, RightsLedger<TEST_ASSET>, KycRegistry, DenyList) {
        setup_with_decimals(s, clock, 0)
    }

    /// As `setup`, but with an explicit `decimals` so whole-share enforcement (one share =
    /// 10^decimals base units) can be exercised with sub-unit precision.
    fun setup_with_decimals(
        s: &mut Scenario,
        clock: &Clock,
        decimals: u8,
    ): (ComplianceRegistry<TEST_ASSET>, RightsLedger<TEST_ASSET>, KycRegistry, DenyList) {
        setup_full(s, clock, decimals)
    }

    /// As `setup_with_decimals` (kept as a distinct helper so the `redeem` path tests read
    /// clearly). All assets are custodial mappings now (mode removed).
    fun setup_full(
        s: &mut Scenario,
        clock: &Clock,
        decimals: u8,
    ): (ComplianceRegistry<TEST_ASSET>, RightsLedger<TEST_ASSET>, KycRegistry, DenyList) {
        kyc::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<TEST_ASSET>(),
            decimals,
            b"TST",
            b"Test Asset",
            b"unit test asset",
            b"https://example.com/icon.svg",
            open_requirement(),
            false,
            s.ctx(),
        );

        s.next_tx(@0x0);
        deny_list::create_for_testing(s.ctx());

        s.next_tx(ADMIN);
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ADMIN, b"id-admin", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, BOB, b"id-bob", HK, 0, EXPIRES, clock, s.ctx());

        let registry = s.take_shared<ComplianceRegistry<TEST_ASSET>>();
        let ledger = s.take_shared<RightsLedger<TEST_ASSET>>();
        let dl = s.take_shared<DenyList>();
        (registry, ledger, kyc_reg, dl)
    }

    fun teardown(
        registry: ComplianceRegistry<TEST_ASSET>,
        ledger: RightsLedger<TEST_ASSET>,
        kyc_reg: KycRegistry,
        dl: DenyList,
    ) {
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(dl);
    }

    // === Role ACL (§4, two-step propose/accept) ===

    /// Each of the three roles is proposed then accepted: after the nominee accepts,
    /// the view updates and the pending nomination is cleared;
    /// the new holder may propose again (supports multi-sig address rotation).
    #[test]
    fun propose_then_accept_roles() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        cr::propose_kyc_admin_role(&mut registry, ALICE, &clock, s.ctx());
        cr::propose_guardian_role(&mut registry, BOB, &clock, s.ctx());
        // propose does not change the current holder
        assert!(cr::issuer(&registry) == ADMIN);
        assert!(cr::kyc_admin(&registry) == ADMIN);
        assert!(cr::guardian(&registry) == ADMIN);
        assert!(cr::pending_issuer(&registry) == option::some(ALICE));
        assert!(cr::pending_kyc_admin(&registry) == option::some(ALICE));
        assert!(cr::pending_guardian(&registry) == option::some(BOB));

        s.next_tx(ALICE);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());
        cr::accept_kyc_admin_role(&mut registry, &clock, s.ctx());
        s.next_tx(BOB);
        cr::accept_guardian_role(&mut registry, &clock, s.ctx());

        assert!(cr::issuer(&registry) == ALICE);
        assert!(cr::kyc_admin(&registry) == ALICE);
        assert!(cr::guardian(&registry) == BOB);
        // accept clears the pending nomination
        assert!(cr::pending_issuer(&registry).is_none());
        assert!(cr::pending_kyc_admin(&registry).is_none());
        assert!(cr::pending_guardian(&registry).is_none());

        // new holder can continue to propose → accept (multi-sig address rotation)
        s.next_tx(ALICE);
        cr::propose_issuer_role(&mut registry, BOB, &clock, s.ctx());
        s.next_tx(BOB);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());
        assert!(cr::issuer(&registry) == BOB);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A non-nominated address calling accept → ENotPendingHolder (core assertion for mis-transfer protection).
    #[test, expected_failure(abort_code = 2010, location = lockstream::compliance_registry)]
    fun accept_by_non_nominee_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(BOB);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// Calling accept with no pending nomination → ENoPendingTransfer.
    #[test, expected_failure(abort_code = 2009, location = lockstream::compliance_registry)]
    fun accept_without_proposal_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::accept_guardian_role(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// Overriding a propose: re-nominating replaces the previous nomination; the old
    /// nominee's accept fails (ENotPendingHolder), while the new nominee can accept.
    #[test]
    fun repropose_overrides_previous_nominee() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        // After an erroneous nomination, re-nominate BOB (override, no cancellation needed first)
        cr::propose_issuer_role(&mut registry, BOB, &clock, s.ctx());
        assert!(cr::pending_issuer(&registry) == option::some(BOB));

        s.next_tx(BOB);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());
        assert!(cr::issuer(&registry) == BOB);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// After an overriding propose, the stale nominee calling accept → ENotPendingHolder.
    #[test, expected_failure(abort_code = 2010, location = lockstream::compliance_registry)]
    fun stale_nominee_accept_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        cr::propose_issuer_role(&mut registry, BOB, &clock, s.ctx());
        s.next_tx(ALICE);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// Cancelling a propose: nomination is cleared; subsequent accept by the nominee → ENoPendingTransfer.
    #[test, expected_failure(abort_code = 2009, location = lockstream::compliance_registry)]
    fun cancel_proposal_blocks_accept() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        cr::cancel_issuer_role_proposal(&mut registry, &clock, s.ctx());
        assert!(cr::pending_issuer(&registry).is_none());
        s.next_tx(ALICE);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// Cancelling with no pending nomination → ENoPendingTransfer.
    #[test, expected_failure(abort_code = 2009, location = lockstream::compliance_registry)]
    fun cancel_without_proposal_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        cr::cancel_issuer_role_proposal(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// The original holder retains full authority before accept (propose does not alter the ACL):
    /// Issuer can mint, KycAdmin can update the Requirement, Guardian can freeze,
    /// and all nominations can be cancelled.
    #[test]
    fun proposer_retains_powers_until_accept() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        cr::propose_kyc_admin_role(&mut registry, ALICE, &clock, s.ctx());
        cr::propose_guardian_role(&mut registry, BOB, &clock, s.ctx());

        // All three role permissions are unaffected by a pending nomination
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 1000);
        cr::set_requirement(&mut registry, kyc::new_requirement(vector[], vector[HK], 0), s.ctx());
        cr::freeze_address(&mut registry, BOB, &clock, s.ctx());
        assert!(cr::is_frozen(&registry, BOB));

        // Reversal path: after all nominations are cancelled, roles remain with the original holders
        cr::cancel_issuer_role_proposal(&mut registry, &clock, s.ctx());
        cr::cancel_kyc_admin_role_proposal(&mut registry, &clock, s.ctx());
        cr::cancel_guardian_role_proposal(&mut registry, &clock, s.ctx());
        assert!(cr::issuer(&registry) == ADMIN);
        assert!(cr::kyc_admin(&registry) == ADMIN);
        assert!(cr::guardian(&registry) == ADMIN);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A non-current Issuer proposing an Issuer transfer → ENotIssuer.
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun propose_issuer_role_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        abort 0
    }

    /// A non-current KycAdmin proposing a KycAdmin transfer → ENotKycAdmin.
    #[test, expected_failure(abort_code = 2001, location = lockstream::compliance_registry)]
    fun propose_kyc_admin_role_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::propose_kyc_admin_role(&mut registry, ALICE, &clock, s.ctx());
        abort 0
    }

    /// A non-current Guardian proposing a Guardian transfer → ENotGuardian.
    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun propose_guardian_role_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::propose_guardian_role(&mut registry, ALICE, &clock, s.ctx());
        abort 0
    }

    /// A non-current holder attempting to cancel a nomination → role assertion rejects it (only the current holder may cancel).
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun cancel_proposal_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        cr::cancel_issuer_role_proposal(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// KycAdmin updates the asset-level Requirement (§5.3).
    #[test]
    fun set_requirement_by_kyc_admin() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);

        let stricter = kyc::new_requirement(vector[840], vector[HK], 1);
        cr::set_requirement(&mut registry, stricter, s.ctx());
        assert!(cr::requirement(&registry) == stricter);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A non-KycAdmin updating the Requirement → ENotKycAdmin (Issuer/Guardian also lack this permission).
    #[test, expected_failure(abort_code = 2001, location = lockstream::compliance_registry)]
    fun set_requirement_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::set_requirement(&mut registry, open_requirement(), s.ctx());
        abort 0
    }

    // === Freeze table (§5.5 / ADR-009-1) ===

    #[test]
    fun freeze_and_unfreeze() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);

        assert!(!cr::is_frozen(&registry, ALICE));
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        assert!(cr::is_frozen(&registry, ALICE));
        assert!(!cr::is_frozen(&registry, BOB));
        cr::unfreeze_address(&mut registry, ALICE, &clock, s.ctx());
        assert!(!cr::is_frozen(&registry, ALICE));

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Freezing an already-frozen address → EAlreadyFrozen.
    #[test, expected_failure(abort_code = 2003, location = lockstream::compliance_registry)]
    fun freeze_twice_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        abort 0
    }

    /// Unfreezing an address that is not frozen → ENotFrozen.
    #[test, expected_failure(abort_code = 2004, location = lockstream::compliance_registry)]
    fun unfreeze_not_frozen_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        cr::unfreeze_address(&mut registry, ALICE, &clock, s.ctx());
        abort 0
    }

    /// A non-Guardian attempting to freeze → ENotGuardian.
    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun freeze_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::freeze_address(&mut registry, BOB, &clock, s.ctx());
        abort 0
    }

    // === Lockup table (§7.4 / ADR-012-3) ===

    /// Tranche accumulation and Clock-based unlock calculation: takes effect automatically at expiry, no transaction required.
    #[test]
    fun lockup_schedule_and_expiry() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);

        // Address with no lockup entries = 0
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 0);

        cr::add_lockups(
            &mut registry,
            ALICE,
            vector[cr::new_lockup_tranche(1000, 600), cr::new_lockup_tranche(2000, 400)],
        );
        // Append additional tranches (second write to the same address accumulates)
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(3000, 50)]);

        clock.set_for_testing(0);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 1050);
        clock.set_for_testing(999);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 1050);
        // unlock_at == now means unlocked (lock condition is unlock_at > now)
        clock.set_for_testing(1000);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 450);
        clock.set_for_testing(2000);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 50);
        clock.set_for_testing(3000);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 0);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Transferable balance = ledger balance − locked amount (shared metric for transfer/to_coin rules).
    #[test]
    fun transferable_balance_respects_lockups() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        rl::credit(&mut ledger, ALICE, 1000);
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(1000, 600)]);

        clock.set_for_testing(0);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 400);
        clock.set_for_testing(1000);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 1000);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// When locked amount ≥ ledger balance, fail-closed returns 0 (no transfer permitted).
    #[test]
    fun transferable_balance_overlocked_is_zero() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        rl::credit(&mut ledger, ALICE, 100);
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(1000, 600)]);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 0);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === mint / burn (§4 Issuer) ===

    /// Issuer mints: Token is delivered to the recipient's wallet and the ledger is credited accordingly.
    #[test]
    fun mint_by_issuer() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 1000);
        assert!(rl::total_supply(&ledger) == 1000);

        s.next_tx(ALICE);
        let minted = s.take_from_sender<Token<TEST_ASSET>>();
        assert!(minted.value() == 1000);
        s.return_to_sender(minted);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Whole-share invariant: with decimals = 6 (one share = 1_000_000 base units), minting a
    /// fractional amount (0.5 share = 500_000) aborts with EFractionalShares (2016).
    #[test, expected_failure(abort_code = 2016, location = lockstream::compliance_registry)]
    fun mint_fractional_shares_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup_with_decimals(&mut s, &clock, 6);
        // 500_000 base units = 0.5 share — not a whole number of shares.
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 500_000, ALICE, &clock, s.ctx());
        abort 0
    }

    /// Whole-share invariant: with decimals = 6, a whole-share amount (2 shares = 2_000_000
    /// base units) mints successfully, and the registry exposes the stored decimals.
    #[test]
    fun mint_whole_shares_with_decimals_ok() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup_with_decimals(&mut s, &clock, 6);
        assert!(cr::decimals(&registry) == 6);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 2_000_000, ALICE, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 2_000_000);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A non-Issuer attempting to mint → ENotIssuer.
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun mint_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        abort 0
    }

    /// Recipient is in the freeze table → ERecipientFrozen (ledger records only qualified holders, §4).
    #[test, expected_failure(abort_code = 2008, location = lockstream::compliance_registry)]
    fun mint_to_frozen_recipient_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        abort 0
    }

    /// Recipient has no KYC entry → kyc::EEntryNotFound (fail-closed, §5.3 check step 1).
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun mint_to_non_kyc_recipient_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, CAROL, &clock, s.ctx());
        abort 0
    }

    /// Recipient's investor class does not meet the asset-level Requirement → kyc::EInvestorClassTooLow
    /// (§5.3 check step 6).
    #[test, expected_failure(abort_code = 3007, location = lockstream::kyc)]
    fun mint_recipient_below_investor_class_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        // Tighten asset-level requirement to professional investor tier; ALICE is retail (class 0)
        cr::set_requirement(&mut registry, kyc::new_requirement(vector[], vector[], 1), s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        abort 0
    }

    /// Issuer burns: the Token object is destroyed and the ledger is debited.
    #[test]
    fun burn_by_issuer() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 700, ADMIN, &clock, s.ctx());
        s.next_tx(ADMIN);
        let minted = s.take_from_sender<Token<TEST_ASSET>>();
        cr::burn(&mut registry, &mut ledger, &kyc_reg, &dl, minted, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ADMIN) == 0);
        assert!(rl::total_supply(&ledger) == 0);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === redeem (ADR-017: holder exits a depositary receipt for the real share, MODE_CUSTODIAL) ===

    /// Custodial mapping: a KYC'd holder redeems their own Token — the object is destroyed and the
    /// ledger is debited (supply reduced). Off-chain custody then delivers the real share.
    #[test]
    fun redeem_by_holder_custodial() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) =
            setup_full(&mut s, &clock, 0);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 1000);

        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<TEST_ASSET>>();
        cr::redeem(&mut registry, &mut ledger, &kyc_reg, &dl, tok, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 0);
        assert!(rl::total_supply(&ledger) == 0);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A frozen holder cannot redeem (exit is blocked while frozen) → ERedeemerFrozen (2019).
    #[test, expected_failure(abort_code = 2019, location = lockstream::compliance_registry)]
    fun redeem_when_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) =
            setup_full(&mut s, &clock, 0);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx()); // ADMIN is Guardian

        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<TEST_ASSET>>();
        cr::redeem(&mut registry, &mut ledger, &kyc_reg, &dl, tok, &clock, s.ctx());
        abort 0
    }

    /// Whole-share invariant on redeem: with decimals = 6, redeeming a fractional Token (0.5 share,
    /// obtainable via secondary trading where fractions are allowed) aborts EFractionalShares (2016).
    #[test, expected_failure(abort_code = 2016, location = lockstream::compliance_registry)]
    fun redeem_fractional_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) =
            setup_full(&mut s, &clock, 6);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 2_000_000, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        let mut tok = s.take_from_sender<Token<TEST_ASSET>>();
        let frac = token::split(&mut tok, 500_000, s.ctx()); // 0.5 share
        token::keep(tok, s.ctx()); // dispose the remainder
        cr::redeem(&mut registry, &mut ledger, &kyc_reg, &dl, frac, &clock, s.ctx());
        abort 0
    }

    // === direct Token→Coin opt-in (§3, Guardian-gated; holder self-unwrap) ===

    /// Default off: a holder cannot self-unwrap until the Guardian enables the direct path
    /// → EDirectToCoinDisabled (2020).
    #[test, expected_failure(abort_code = 2020, location = lockstream::compliance_registry)]
    fun direct_to_coin_disabled_by_default() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup_full(&mut s, &clock, 0);
        assert!(!cr::is_direct_to_coin_enabled(&registry));

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<TEST_ASSET>>();
        let coin = cr::to_coin(&mut registry, &mut ledger, &kyc_reg, &dl, tok, &clock, s.ctx());
        coin::burn_for_testing(coin);
        abort 0
    }

    /// Happy path: Guardian enables the direct path, then a KYC'd holder self-unwraps their Token<T>
    /// into a Coin<T>. The ledger is debited (rights form retired) and the returned coin carries the
    /// full value.
    #[test]
    fun direct_to_coin_happy() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup_full(&mut s, &clock, 0);

        cr::enable_direct_to_coin(&mut registry, s.ctx()); // ADMIN is Guardian
        assert!(cr::is_direct_to_coin_enabled(&registry));

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 1000);

        s.next_tx(ALICE);
        let mut tok = s.take_from_sender<Token<TEST_ASSET>>();
        let part = token::split(&mut tok, 400, s.ctx());
        token::keep(tok, s.ctx()); // keep the 600 remainder in the rights form
        let coin = cr::to_coin(&mut registry, &mut ledger, &kyc_reg, &dl, part, &clock, s.ctx());

        assert!(coin::value(&coin) == 400);
        // Ledger debited by the unwrapped amount; the rest stays in the rights form.
        assert!(rl::balance_of(&ledger, ALICE) == 600);
        coin::burn_for_testing(coin);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A frozen holder cannot self-unwrap (exit blocked while frozen) → EConverterFrozen (2021).
    #[test, expected_failure(abort_code = 2021, location = lockstream::compliance_registry)]
    fun direct_to_coin_when_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup_full(&mut s, &clock, 0);

        cr::enable_direct_to_coin(&mut registry, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());

        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<TEST_ASSET>>();
        let coin = cr::to_coin(&mut registry, &mut ledger, &kyc_reg, &dl, tok, &clock, s.ctx());
        coin::burn_for_testing(coin);
        abort 0
    }

    /// Global pause freezes the direct unwrap too (the Coin form is the §10 pause-controlled
    /// form) → EGloballyPaused (2011).
    #[test, expected_failure(abort_code = 2011, location = lockstream::compliance_registry)]
    fun direct_to_coin_when_globally_paused_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl) = setup_full(&mut s, &clock, 0);

        cr::enable_direct_to_coin(&mut registry, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        // Pause takes effect next epoch (deny_list v2 semantics, checked against the current epoch).
        s.next_epoch(ALICE);
        let tok = s.take_from_sender<Token<TEST_ASSET>>();
        let coin = cr::to_coin(&mut registry, &mut ledger, &kyc_reg, &dl, tok, &clock, s.ctx());
        coin::burn_for_testing(coin);
        abort 0
    }

    /// Only the Guardian may flip the direct-path switch → ENotGuardian (2002).
    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun direct_to_coin_enable_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup_full(&mut s, &clock, 0);
        s.next_tx(ALICE);
        cr::enable_direct_to_coin(&mut registry, s.ctx());
        abort 0
    }

    // === deny_list and global pause (§10 Guardian) ===

    #[test]
    fun deny_list_add_and_remove() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, mut dl) = setup(&mut s, &clock);

        cr::deny_list_add(&mut registry, &mut dl, ALICE, &clock, s.ctx());
        assert!(coin::deny_list_v2_contains_next_epoch<TEST_ASSET>(&dl, ALICE));
        cr::deny_list_remove(&mut registry, &mut dl, ALICE, &clock, s.ctx());
        assert!(!coin::deny_list_v2_contains_next_epoch<TEST_ASSET>(&dl, ALICE));

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun deny_list_add_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, mut dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::deny_list_add(&mut registry, &mut dl, BOB, &clock, s.ctx());
        abort 0
    }

    /// Global pause toggle (created with allow_global_pause = true, §10).
    #[test]
    fun global_pause_toggle() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, mut dl) = setup(&mut s, &clock);

        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        assert!(coin::deny_list_v2_is_global_pause_enabled_next_epoch<TEST_ASSET>(&dl));
        cr::disable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        assert!(!coin::deny_list_v2_is_global_pause_enabled_next_epoch<TEST_ASSET>(&dl));

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun global_pause_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, mut dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        abort 0
    }

    /// D-2 / §10: Under global pause (takes effect next epoch, checked against current epoch),
    /// Issuer mint → EGloballyPaused (Token mint is not automatically intercepted by the framework; explicit check required).
    #[test, expected_failure(abort_code = 2011, location = lockstream::compliance_registry)]
    fun mint_rejected_when_globally_paused() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl) = setup(&mut s, &clock);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        abort 0
    }

    /// D-2 / §10: Under global pause, Issuer burn → EGloballyPaused (same check criterion as mint).
    #[test, expected_failure(abort_code = 2011, location = lockstream::compliance_registry)]
    fun burn_rejected_when_globally_paused() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 700, ADMIN, &clock, s.ctx());
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        let minted = s.take_from_sender<Token<TEST_ASSET>>();
        cr::burn(&mut registry, &mut ledger, &kyc_reg, &dl, minted, &clock, s.ctx());
        abort 0
    }

    // === Per-asset adapter override table (§3 to_coin gate, allow/deny, Guardian) ===

    /// allow → override is some(true); deny → override is some(false); a witness that was never
    /// set carries no override (none, the rules gate then follows the global official default).
    /// Both entry points are idempotent insert-or-update (no abort on re-application).
    #[test]
    fun allow_then_deny_sets_override() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);

        let adapter = type_name::with_defining_ids<TestAdapter>();
        // No explicit override yet: follow the global default.
        assert!(cr::adapter_override(&registry, adapter) == option::none());

        // allow → explicit override = true
        cr::allow_adapter<TEST_ASSET, TestAdapter>(&mut registry, &clock, s.ctx());
        assert!(cr::adapter_override(&registry, adapter) == option::some(true));
        // Other witness types are unaffected (still no override).
        assert!(
            cr::adapter_override(&registry, type_name::with_defining_ids<OtherAdapter>())
                == option::none(),
        );

        // deny re-applied over the same adapter flips the override in place (§11.2: deprecated /
        // compromised adapters must be de-registerable; revoke = deny).
        cr::deny_adapter<TEST_ASSET, TestAdapter>(&mut registry, &clock, s.ctx());
        assert!(cr::adapter_override(&registry, adapter) == option::some(false));
        // Idempotent: re-denying keeps it false (no abort on re-application).
        cr::deny_adapter<TEST_ASSET, TestAdapter>(&mut registry, &clock, s.ctx());
        assert!(cr::adapter_override(&registry, adapter) == option::some(false));

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A non-Guardian attempting to allow an adapter → ENotGuardian.
    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun allow_adapter_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::allow_adapter<TEST_ASSET, TestAdapter>(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// A non-Guardian attempting to deny an adapter → ENotGuardian.
    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun deny_adapter_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        cr::deny_adapter<TEST_ASSET, TestAdapter>(&mut registry, &clock, s.ctx());
        abort 0
    }

    // === Force reissue (§6 / ADR-009 option C) ===

    /// Full flow: freeze → retire old address → reissue equal amount to new address,
    /// lockup tranches migrate with the balance (§5.4/§6),
    /// retired amount is credited to retired, retired amount equals reissued amount (INV-11).
    #[test]
    fun force_reissue_moves_balance_and_lockups() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(5000, 400)]);
        // ADR-009 step 1: freeze first (does not affect the reissue flow itself)
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());

        // Dual-control: ADMIN holds Guardian (propose) and Issuer (approve) here.
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, BOB, &clock, s.ctx());

        // Ledger: old address zeroed, new address credited with equal amount, retired amount recorded
        assert!(rl::balance_of(&ledger, ALICE) == 0);
        assert!(rl::balance_of(&ledger, BOB) == 1000);
        assert!(rl::retired(&ledger) == 1000);
        assert!(rl::total_supply(&ledger) == 1000);
        // Lockup tranches migrate with the balance (lockup must not escape via the remediation flow)
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 0);
        assert!(cr::locked_amount(&registry, BOB, &clock) == 400);
        assert!(cr::transferable_balance(&registry, &ledger, BOB, &clock) == 600);

        // New address actually holds the reissued Token object
        s.next_tx(BOB);
        let reissued = s.take_from_sender<Token<TEST_ASSET>>();
        assert!(reissued.value() == 1000);
        s.return_to_sender(reissued);

        // The old Token object remains in ALICE's wallet (user-owned objects are not touched),
        // but the ledger balance is 0 → dead token (INV-12 rule-side checks are in the rules module tests)
        s.next_tx(ALICE);
        let dead = s.take_from_sender<Token<TEST_ASSET>>();
        assert!(dead.value() == 1000);
        s.return_to_sender(dead);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// A non-Guardian attempting to propose a force reissue → ENotGuardian.
    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun propose_reissue_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        // ALICE is neither Guardian nor any role
        s.next_tx(ALICE);
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        abort 0
    }

    /// A non-Issuer attempting to approve a pending force reissue → ENotIssuer.
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun approve_reissue_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        // ADMIN (Guardian) proposes; hand the Issuer role away so ADMIN can no longer approve.
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());
        // ADMIN is no longer the Issuer → approve aborts ENotIssuer.
        s.next_tx(ADMIN);
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, BOB, &clock, s.ctx());
        abort 0
    }

    /// approve_reissue with no pending proposal → ENoPendingReissue.
    #[test, expected_failure(abort_code = 2013, location = lockstream::compliance_registry)]
    fun approve_reissue_without_proposal_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, BOB, &clock, s.ctx());
        abort 0
    }

    /// approve_reissue whose re-stated (old, new) do not match the pending proposal → EReissueParamMismatch.
    #[test, expected_failure(abort_code = 2014, location = lockstream::compliance_registry)]
    fun approve_reissue_param_mismatch_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        // Issuer approves a different new_addr than the Guardian proposed → mismatch.
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, ADMIN, &clock, s.ctx());
        abort 0
    }

    /// Either the Issuer or the Guardian may cancel a pending proposal; after cancel the slot is
    /// cleared and a subsequent approve aborts ENoPendingReissue. Here ADMIN holds both roles, so
    /// it exercises both cancel branches (issuer == guardian == ADMIN), then verifies the slot is empty.
    #[test, expected_failure(abort_code = 2013, location = lockstream::compliance_registry)]
    fun cancel_reissue_then_approve_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        cr::cancel_reissue_proposal(&mut registry, &clock, s.ctx());
        // Slot cleared → approving the (now absent) proposal aborts.
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, BOB, &clock, s.ctx());
        abort 0
    }

    /// cancel by the Guardian (distinct from the Issuer) succeeds and clears the slot.
    #[test]
    fun cancel_reissue_by_guardian_clears_pending() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());

        // Split roles: ALICE becomes the Issuer, ADMIN stays the Guardian.
        cr::propose_issuer_role(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        cr::accept_issuer_role(&mut registry, &clock, s.ctx());

        // Guardian (ADMIN) proposes, then Guardian (ADMIN) cancels its own proposal.
        s.next_tx(ADMIN);
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        cr::cancel_reissue_proposal(&mut registry, &clock, s.ctx());

        // Re-propose so the Issuer (ALICE) can cancel a Guardian proposal as well.
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        s.next_tx(ALICE);
        cr::cancel_reissue_proposal(&mut registry, &clock, s.ctx());

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// cancel by a third party (neither Issuer nor Guardian) → ENotIssuerOrGuardian.
    #[test, expected_failure(abort_code = 2015, location = lockstream::compliance_registry)]
    fun cancel_reissue_by_third_party_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        // BOB holds no role → cancel aborts.
        s.next_tx(BOB);
        cr::cancel_reissue_proposal(&mut registry, &clock, s.ctx());
        abort 0
    }

    /// Reissue recipient is in the freeze table → ERecipientFrozen.
    #[test, expected_failure(abort_code = 2008, location = lockstream::compliance_registry)]
    fun force_reissue_to_frozen_recipient_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::freeze_address(&mut registry, BOB, &clock, s.ctx());
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, BOB, &clock, s.ctx());
        abort 0
    }

    /// Reissue where old and new address are the same → EReissueSameAddress at propose time
    /// (in-place "reissue" has no remediation semantics and would only inflate retired and create an equal dead Token).
    #[test, expected_failure(abort_code = 2012, location = lockstream::compliance_registry)]
    fun force_reissue_same_address_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::propose_reissue(&mut registry, ALICE, ALICE, &clock, s.ctx());
        abort 0
    }

    /// old_addr has been kyc::unbind (entry deleted) → force_reissue does not abort:
    /// ledger balance migrates normally, event old_identity_id is left empty (try_identity_of → none).
    /// Key invariant: remediation transactions must not fail due to missing identity metadata (ADR-012 documented behavior).
    #[test]
    fun force_reissue_unbound_old_addr_does_not_abort() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, mut kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());

        // ALICE's kyc entry is revoked + unbound (old-address retirement migration scenario) — after
        // entry deletion, the original force_reissue's kyc::identity_of(old_addr) would abort.
        s.next_tx(ADMIN);
        kyc::revoke(&mut kyc_reg, ALICE, &clock, s.ctx());
        kyc::unbind(&mut kyc_reg, ALICE, &clock, s.ctx());
        assert!(!kyc::contains(&kyc_reg, ALICE));

        // Does not abort: balance migration succeeds (BOB KYC is valid)
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, BOB, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 0);
        assert!(rl::balance_of(&ledger, BOB) == 1000);
        assert!(rl::retired(&ledger) == 1000);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Reissue recipient has no KYC → kyc::EEntryNotFound (ledger records only qualified holders).
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun force_reissue_to_non_kyc_recipient_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::propose_reissue(&mut registry, ALICE, CAROL, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, CAROL, &clock, s.ctx());
        abort 0
    }

    // === INV-1 second equation (treasury_supply view, O-3) ===

    /// INV-1 second equation assertion: treasury_supply = ledger total_supply + retired
    /// (Phase 1 to_coin fully disabled ⟹ total Coin<T> objects = 0, object layer equals total Token objects).
    fun assert_inv1(
        registry: &ComplianceRegistry<TEST_ASSET>,
        ledger: &RightsLedger<TEST_ASSET>,
    ) {
        assert!(cr::treasury_supply(registry) == rl::total_supply(ledger) + rl::retired(ledger));
    }

    /// INV-1 second equation: treasury_supply (total object-layer supply, read-only via internal TreasuryCap)
    /// = ledger total_supply + retired, maintained before and after mint / burn / force_reissue
    /// (Phase 1 has no Coin<T> outflow; force_reissue counts reissued amount in the object layer,
    /// retired amount in retired, dead Tokens are not destroyed).
    #[test]
    fun inv1_treasury_supply_matches_ledger() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        assert!(cr::treasury_supply(&registry) == 0);
        assert_inv1(&registry, &ledger);

        // mint: object layer and ledger both increase by +1700
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 700, ADMIN, &clock, s.ctx());
        assert!(cr::treasury_supply(&registry) == 1700);
        assert_inv1(&registry, &ledger);

        // burn: object layer and ledger both decrease by −700
        s.next_tx(ADMIN);
        let minted = s.take_from_sender<Token<TEST_ASSET>>();
        cr::burn(&mut registry, &mut ledger, &kyc_reg, &dl, minted, &clock, s.ctx());
        assert!(cr::treasury_supply(&registry) == 1000);
        assert_inv1(&registry, &ledger);

        // force_reissue: object layer +1000 (reissued), ledger total_supply unchanged,
        // retired +1000 (old Token becomes dead, not destroyed) — equation still holds
        cr::propose_reissue(&mut registry, ALICE, BOB, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, ALICE, BOB, &clock, s.ctx());
        assert!(cr::treasury_supply(&registry) == 2000);
        assert!(rl::total_supply(&ledger) == 1000 && rl::retired(&ledger) == 1000);
        assert_inv1(&registry, &ledger);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }
}
