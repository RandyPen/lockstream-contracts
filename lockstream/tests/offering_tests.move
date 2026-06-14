/// §7 Offering module unit tests (test_scenario full-path: issuance::create_asset +
/// kyc attest for multiple users):
/// - M1 allocation: full allocation when under-subscribed, oversubscription pro-rata
///   hand-calculated verification (lot floor division + accounting identity
///   Σretained + Σrefunded = Σcontributed, INV-9);
/// - soft_cap not reached → full refund, Issuer cancel → full refund (claim_refund channel);
/// - identity aggregated quota (dual-address aggregate exceeds max → reject /
///   aggregate satisfies min → accept, INV-10);
/// - access control: no KYC / blocked jurisdiction → reject (fail-closed, INV-13/14);
/// - window and state machine: outside window → reject, premature close → reject,
///   duplicate close / terminal-state operations → all reject (INV-15 one-way);
/// - claim deferral: KYC-expired claim deferred (claimable after renewal, ADR-012-2),
///   duplicate claim → reject;
/// - §7.4 lockup schedule write and transferable_balance (rounding remainder merged into last tranche);
/// - withdraw_proceeds: Issuer only, batched per claim settlement cadence;
/// - D7 global pause: subscribe / claim rejected.
#[test_only]
module lockstream::offering_tests {
    use sui::clock::{Self, Clock};
    use sui::coin::{Self, Coin};
    use sui::deny_list::{Self, DenyList};
    use sui::sui::SUI;
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::Token;
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::offering::{Self, Offering, Tranche};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::test_asset::TEST_ASSET;

    /// Deployer = Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    const ALICE: address = @0xA1;
    const BOB: address = @0xB0;
    /// CAROL and DAVE share the same identity (id-carol) — identity aggregated quota test case
    const CAROL: address = @0xCA;
    const DAVE: address = @0xDA;
    /// Address without KYC
    const EVE: address = @0xEE;
    /// US jurisdiction address (blocked test case)
    const FRANK: address = @0xF0;

    const HK: u16 = 344;
    const US: u16 = 840;
    const EXPIRES: u64 = 1_000_000_000;

    // Default issuance parameters: 100 lots × 10 T = 1000 T, 100 R/lot (full consideration 10_000 R)
    const OPEN_AT: u64 = 1_000;
    const CLOSE_AT: u64 = 2_000;
    const OFFERED: u64 = 1_000;
    const PRICE: u64 = 100;
    const LOT: u64 = 10;
    const MIN: u64 = 100;
    const MAX: u64 = 1_000_000;
    const SOFT_CAP: u64 = 500;

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): KycRegistry singleton + create_asset; tx2 (@0x0): DenyList;
    /// tx3 (ADMIN): register issuer and attest five users (EVE skips KYC; CAROL and
    /// DAVE share identity; FRANK is US jurisdiction), extract all shared objects.
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (ComplianceRegistry<TEST_ASSET>, RightsLedger<TEST_ASSET>, KycRegistry, DenyList) {
        setup_with_decimals(s, clock, 0)
    }

    /// As `setup`, but with an explicit `decimals` so the whole-share lot_size guard (one share =
    /// 10^decimals base units) can be exercised with sub-unit precision.
    fun setup_with_decimals(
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
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );

        // DenyList singleton must be created by the system address (framework asserts sender == @0x0)
        s.next_tx(@0x0);
        deny_list::create_for_testing(s.ctx());

        s.next_tx(ADMIN);
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, BOB, b"id-bob", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, CAROL, b"id-carol", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, DAVE, b"id-carol", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, FRANK, b"id-frank", US, 0, EXPIRES, clock, s.ctx());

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

    /// Create an offering with default window/size (variable parameters: quota, soft_cap,
    /// withdrawal, fee rate, lockup). Caller must be in an ADMIN (Issuer) transaction.
    fun create_offering_with(
        registry: &ComplianceRegistry<TEST_ASSET>,
        min: u64,
        max: u64,
        soft_cap: u64,
        allow_withdrawal: bool,
        fee_bps: u64,
        lockup: vector<Tranche>,
        clock: &Clock,
        ctx: &mut TxContext,
    ) {
        offering::create_offering<TEST_ASSET, SUI>(
            registry,
            open_requirement(),
            OPEN_AT,
            CLOSE_AT,
            OFFERED,
            PRICE,
            LOT,
            min,
            max,
            soft_cap,
            allow_withdrawal,
            fee_bps,
            lockup,
            clock,
            ctx,
        );
    }

    fun create_default_offering(
        registry: &ComplianceRegistry<TEST_ASSET>,
        clock: &Clock,
        ctx: &mut TxContext,
    ) {
        create_offering_with(registry, MIN, MAX, SOFT_CAP, false, 0, vector[], clock, ctx);
    }

    /// Subscribe amount as addr (mint test SUI into escrow).
    fun subscribe_as(
        s: &mut Scenario,
        off: &mut Offering<TEST_ASSET, SUI>,
        registry: &ComplianceRegistry<TEST_ASSET>,
        kyc_reg: &KycRegistry,
        dl: &DenyList,
        addr: address,
        amount: u64,
        clock: &Clock,
    ) {
        s.next_tx(addr);
        let payment = coin::mint_for_testing<SUI>(amount, s.ctx());
        offering::subscribe(off, registry, kyc_reg, dl, payment, clock, s.ctx());
    }

    // === create_offering (configuration validation + Issuer assertion) ===

    /// Successful creation: shared Offering, initial status Pending, escrow/total subscribed are zero.
    #[test]
    fun create_offering_success() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());

        s.next_tx(ADMIN);
        let off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        assert!(offering::status(&off) == offering::status_pending());
        assert!(offering::total_subscribed(&off) == 0);
        assert!(offering::escrow_value(&off) == 0);
        assert!(offering::proceeds_accrued(&off) == 0);
        assert!(offering::fee_reserved(&off) == 0);
        assert!(offering::requirement(&off) == open_requirement());
        assert!(offering::subscription_of(&off, ALICE) == 0);
        assert!(!offering::has_claimed(&off, ALICE));

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Non-Issuer creation → ENotIssuer (role assertion via ComplianceRegistry).
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun create_offering_not_issuer() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        create_default_offering(&registry, &clock, s.ctx());
        abort 0
    }

    /// Inverted window (open_at ≥ close_at) → EInvalidConfig.
    #[test, expected_failure(abort_code = 6000, location = lockstream::offering)]
    fun create_offering_inverted_window() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        offering::create_offering<TEST_ASSET, SUI>(
            &registry, open_requirement(), CLOSE_AT, OPEN_AT, OFFERED, PRICE, LOT,
            MIN, MAX, SOFT_CAP, false, 0, vector[], &clock, s.ctx(),
        );
        abort 0
    }

    /// Offered amount not a multiple of lot_size → EInvalidConfig.
    #[test, expected_failure(abort_code = 6000, location = lockstream::offering)]
    fun create_offering_offered_not_lot_multiple() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        offering::create_offering<TEST_ASSET, SUI>(
            &registry, open_requirement(), OPEN_AT, CLOSE_AT, 1_005, PRICE, LOT,
            MIN, MAX, SOFT_CAP, false, 0, vector[], &clock, s.ctx(),
        );
        abort 0
    }

    /// Lockup bps sum ≠ 10000 → EInvalidConfig.
    #[test, expected_failure(abort_code = 6000, location = lockstream::offering)]
    fun create_offering_lockup_bps_not_full() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        let lockup = vector[offering::new_tranche(10_000, 5_000), offering::new_tranche(20_000, 4_000)];
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 0, lockup, &clock, s.ctx());
        abort 0
    }

    /// fee_bps > 10000 → EInvalidConfig.
    #[test, expected_failure(abort_code = 6000, location = lockstream::offering)]
    fun create_offering_fee_too_high() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 10_001, vector[], &clock, s.ctx());
        abort 0
    }

    /// min > max → EInvalidConfig.
    #[test, expected_failure(abort_code = 6000, location = lockstream::offering)]
    fun create_offering_min_above_max() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        create_offering_with(&registry, 5_000, 4_000, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        abort 0
    }

    // === subscribe (window, lot alignment, access control, identity aggregation, D6/INV-10) ===

    /// Subscribe and top-up: recorded per contributing address, status Pending → Open, escrow credited in sync.
    #[test]
    fun subscribe_and_top_up() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());

        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        assert!(offering::status(&off) == offering::status_open());
        assert!(offering::subscription_of(&off, ALICE) == 2_000);
        assert!(offering::total_subscribed(&off) == 2_000);
        assert!(offering::escrow_value(&off) == 2_000);

        // Can top up within the window
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 1_000, &clock);
        assert!(offering::subscription_of(&off, ALICE) == 3_000);
        assert!(offering::total_subscribed(&off) == 3_000);
        assert!(offering::escrow_value(&off) == 3_000);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 3_000);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Window not yet open → EWindowNotOpen.
    #[test, expected_failure(abort_code = 6002, location = lockstream::offering)]
    fun subscribe_before_window() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        // clock is still 0 < OPEN_AT
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        abort 0
    }

    /// Window has expired (close not yet triggered) → EWindowClosed.
    #[test, expected_failure(abort_code = 6003, location = lockstream::offering)]
    fun subscribe_after_window() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(CLOSE_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        abort 0
    }

    /// Amount not a multiple of price (R per lot) → ENotLotAligned.
    #[test, expected_failure(abort_code = 6012, location = lockstream::offering)]
    fun subscribe_not_lot_aligned() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 150, &clock);
        abort 0
    }

    /// Zero-amount subscription → EZeroAmount.
    #[test, expected_failure(abort_code = 6014, location = lockstream::offering)]
    fun subscribe_zero_amount() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 0, &clock);
        abort 0
    }

    /// Below per_identity.min → EBelowMinimum.
    #[test, expected_failure(abort_code = 6005, location = lockstream::offering)]
    fun subscribe_below_min() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, 300, MAX, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 100, &clock);
        abort 0
    }

    /// Single address exceeds per_identity.max → EAboveMaximum.
    #[test, expected_failure(abort_code = 6006, location = lockstream::offering)]
    fun subscribe_above_max() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, 5_000, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 5_100, &clock);
        abort 0
    }

    /// §5.2 / INV-10: same identity, two-address aggregate contribution exceeds max → second address rejected
    /// (prevents bypassing the limit by switching wallets).
    #[test, expected_failure(abort_code = 6006, location = lockstream::offering)]
    fun subscribe_identity_two_addresses_exceed_max() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, 5_000, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        // CAROL and DAVE share identity: 3000 + 2100 = 5100 > 5000
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 3_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, DAVE, 2_100, &clock);
        abort 0
    }

    /// Positive effect of identity aggregation on min: the second address's single contribution
    /// is below min individually, but the identity aggregate meets min so it is accepted
    /// (min/max are enforced at the identity level).
    #[test]
    fun subscribe_identity_min_aggregated() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, 300, MAX, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 300, &clock);
        // DAVE's single contribution 100 < min 300, but identity aggregate 400 ≥ 300
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, DAVE, 100, &clock);
        assert!(offering::identity_subscription_of(&off, b"id-carol") == 400);
        assert!(offering::subscription_of(&off, CAROL) == 300);
        assert!(offering::subscription_of(&off, DAVE) == 100);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// §5.2 / ADR-012: identity two-address cumulative quota is tracked in the Offering's
    /// internal self-accounting table. CAROL + DAVE (same id-carol) aggregate equals
    /// identity_subscription_of, and per-address SubInfo are independent (basis for pro-rata allocation).
    #[test]
    fun subscribe_identity_two_addresses_aggregate() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, 5_000, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 3_000, &clock);
        // Self-accounting table records id-carol = 3000 (CAROL single address)
        assert!(offering::identity_subscription_of(&off, b"id-carol") == 3_000);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, DAVE, 1_500, &clock);
        // Aggregate 4500 ≤ 5000 (max enforced at identity level, accepted)
        assert!(offering::identity_subscription_of(&off, b"id-carol") == 4_500);
        // per-address SubInfo are independent (basis for pro-rata allocation, unaffected by aggregation)
        assert!(offering::subscription_of(&off, CAROL) == 3_000);
        assert!(offering::subscription_of(&off, DAVE) == 1_500);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// After withdrawal the quota is restored and re-subscription is possible: withdraw_subscription
    /// decrements the identity self-accounting in sync; the released quota can be re-subscribed
    /// by the same identity (funds returned, quota returned).
    #[test]
    fun withdraw_refunds_quota_then_resubscribe() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        // max = 3000: ALICE subscribes at the cap then withdraws; quota must fall before re-subscribing
        create_offering_with(&registry, MIN, 3_000, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 3_000, &clock);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 3_000);

        // Withdraw 2000 → self-accounting drops to 1000 (quota restored)
        s.next_tx(ALICE);
        let c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 2_000, &clock, s.ctx());
        coin::burn_for_testing(c);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 1_000);

        // Released 2000 quota can be re-subscribed (aggregate back to 3000 = max, accepted)
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 3_000);
        assert!(offering::subscription_of(&off, ALICE) == 3_000);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Core regression (ADR-012): after unbinding the old address and re-attesting with a new one,
    /// the identity quota is **not reset**. The original addresses_of traversal accounting would be
    /// zeroed by KYC address-set changes; approach B self-accounting is decoupled from the address set,
    /// so quota is permanently accumulated and consumed.
    #[test, expected_failure(abort_code = 6006, location = lockstream::offering)]
    fun unbind_rebind_does_not_reset_identity_quota() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, mut kyc_reg, dl) = setup(&mut s, &clock);
        // max = 5000: CAROL first occupies 4000; after unbind and re-attest, another 1500 should exceed the limit
        create_offering_with(&registry, MIN, 5_000, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 4_000, &clock);
        assert!(offering::identity_subscription_of(&off, b"id-carol") == 4_000);

        // unbind CAROL (old address removed from id-carol address set), re-attest EVE to the same identity
        s.next_tx(ADMIN);
        kyc::revoke(&mut kyc_reg, CAROL, &clock, s.ctx());
        kyc::unbind(&mut kyc_reg, CAROL, &clock, s.ctx());
        kyc::attest(&mut kyc_reg, EVE, b"id-carol", HK, 0, EXPIRES, &clock, s.ctx());

        // Self-accounting is unaffected by address-set changes: id-carol still accumulates 4000
        assert!(offering::identity_subscription_of(&off, b"id-carol") == 4_000);

        // EVE (new address for id-carol) subscribes another 1500 → aggregate 5500 > 5000 → EAboveMaximum.
        // Under the old bug, addresses_of contained only EVE so aggregation started from 0 and would pass (quota reset).
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, EVE, 1_500, &clock);
        abort 0
    }

    /// Address without KYC subscribes → kyc::EEntryNotFound (fail-closed, INV-13/14).
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun subscribe_without_kyc() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, EVE, 2_000, &clock);
        abort 0
    }

    /// Offering-level Requirement blocks US (Reg S compatible configuration, CA-1) →
    /// US jurisdiction subscriber rejected (kyc::EJurisdictionBlocked).
    #[test, expected_failure(abort_code = 3005, location = lockstream::kyc)]
    fun subscribe_blocked_jurisdiction() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        offering::create_offering<TEST_ASSET, SUI>(
            &registry, kyc::new_requirement(vector[US], vector[], 0),
            OPEN_AT, CLOSE_AT, OFFERED, PRICE, LOT,
            MIN, MAX, SOFT_CAP, false, 0, vector[], &clock, s.ctx(),
        );
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, FRANK, 2_000, &clock);
        abort 0
    }

    /// Subscribe after Settled → EWrongStatus (state machine takes priority over window check).
    #[test, expected_failure(abort_code = 6001, location = lockstream::offering)]
    fun subscribe_after_settled() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(BOB);
        offering::close(&mut off, &dl, &clock, s.ctx());
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 2_000, &clock);
        abort 0
    }

    // === withdraw_subscription (in-window withdrawal, operator configuration option) ===

    /// Offering with withdrawal not enabled → EWithdrawalNotAllowed.
    #[test, expected_failure(abort_code = 6007, location = lockstream::offering)]
    fun withdraw_not_allowed() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        s.next_tx(ALICE);
        let _c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 1_000, &clock, s.ctx());
        abort 0
    }

    /// Partial withdrawal then full withdrawal: accounting and escrow drop in sync; record removed after full withdrawal.
    #[test]
    fun withdraw_partial_then_full() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);

        s.next_tx(ALICE);
        let c1 = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 1_000, &clock, s.ctx());
        assert!(c1.value() == 1_000);
        assert!(offering::subscription_of(&off, ALICE) == 1_000);
        assert!(offering::total_subscribed(&off) == 1_000);
        assert!(offering::escrow_value(&off) == 1_000);
        coin::burn_for_testing(c1);

        let c2 = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 1_000, &clock, s.ctx());
        assert!(c2.value() == 1_000);
        assert!(offering::subscription_of(&off, ALICE) == 0);
        assert!(offering::total_subscribed(&off) == 0);
        assert!(offering::escrow_value(&off) == 0);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 0);
        coin::burn_for_testing(c2);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// M-2 regression: a mid-window KYC re-attestation (unbind old identity + attest a new one)
    /// must migrate the address's prior contribution from the old identity bucket to the new one,
    /// so a subsequent full withdrawal is underflow-free and both buckets stay consistent.
    /// Pre-fix: subscribe overwrote sub.identity_id and only credited the top-up to the new
    /// bucket, leaving identity_subscribed[new] < sub.amount → withdraw_subscription underflowed.
    #[test]
    fun withdraw_after_reattestation_migrates_identity_bucket() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, mut kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);

        // ALICE subscribes 2000 under her original identity id-alice.
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        assert!(offering::subscription_of(&off, ALICE) == 2_000);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 2_000);

        // Mid-window re-attestation: revoke + unbind ALICE, re-attest under a new identity id-a2.
        s.next_tx(ADMIN);
        kyc::revoke(&mut kyc_reg, ALICE, &clock, s.ctx());
        kyc::unbind(&mut kyc_reg, ALICE, &clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-a2", HK, 0, EXPIRES, &clock, s.ctx());

        // ALICE tops up 1000 under id-a2. The migration moves her prior 2000 from id-alice to
        // id-a2, so id-a2 = 3000 (= sub.amount) and id-alice = 0 (no quota drift).
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 1_000, &clock);
        assert!(offering::subscription_of(&off, ALICE) == 3_000);
        assert!(offering::identity_subscription_of(&off, b"id-a2") == 3_000);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 0);

        // Full withdrawal of X+Y = 3000 succeeds (pre-fix this underflow-aborted on 3000 - 3000
        // computed against an under-credited bucket). Returns a Coin of 3000 and zeroes buckets.
        s.next_tx(ALICE);
        let c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 3_000, &clock, s.ctx());
        assert!(c.value() == 3_000);
        coin::burn_for_testing(c);
        assert!(offering::subscription_of(&off, ALICE) == 0);
        assert!(offering::identity_subscription_of(&off, b"id-a2") == 0);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 0);
        assert!(offering::total_subscribed(&off) == 0);
        assert!(offering::escrow_value(&off) == 0);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Normal path unchanged: same-identity top-up then full withdrawal stays consistent (no
    /// migration triggered when the identity does not change between subscriptions).
    #[test]
    fun withdraw_after_same_identity_topup() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);

        // Two top-ups under the same identity aggregate to 3000.
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 1_000, &clock);
        assert!(offering::subscription_of(&off, ALICE) == 3_000);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 3_000);

        // Full withdrawal succeeds and zeroes the bucket.
        s.next_tx(ALICE);
        let c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 3_000, &clock, s.ctx());
        assert!(c.value() == 3_000);
        coin::burn_for_testing(c);
        assert!(offering::subscription_of(&off, ALICE) == 0);
        assert!(offering::identity_subscription_of(&off, b"id-alice") == 0);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Withdrawal exceeds this address's subscribed amount → EWithdrawExceedsSubscription.
    #[test, expected_failure(abort_code = 6011, location = lockstream::offering)]
    fun withdraw_exceeds_subscription() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        s.next_tx(ALICE);
        let _c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 2_100, &clock, s.ctx());
        abort 0
    }

    /// INV-10 post-withdrawal: withdrawal causes identity balance to fall into (0, min) → EBelowMinimum.
    #[test, expected_failure(abort_code = 6005, location = lockstream::offering)]
    fun withdraw_breaks_identity_min() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, 300, MAX, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 400, &clock);
        s.next_tx(ALICE);
        // Remaining 200 ∈ (0, 300) → rejected
        let _c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 200, &clock, s.ctx());
        abort 0
    }

    /// Withdrawal after window closes → EWindowClosed (must use the post-close settlement/refund channel).
    #[test, expected_failure(abort_code = 6003, location = lockstream::offering)]
    fun withdraw_after_window() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ALICE);
        let _c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 1_000, &clock, s.ctx());
        abort 0
    }

    // === close (§7.3-2) ===

    /// Premature close → EWindowNotClosed.
    #[test, expected_failure(abort_code = 6004, location = lockstream::offering)]
    fun close_before_deadline() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        s.next_tx(BOB);
        offering::close(&mut off, &dl, &clock, s.ctx());
        abort 0
    }

    /// Duplicate close → EWrongStatus (INV-15 one-way, no duplicate settlement surface).
    #[test, expected_failure(abort_code = 6001, location = lockstream::offering)]
    fun close_twice() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(BOB);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::close(&mut off, &dl, &clock, s.ctx());
        abort 0
    }

    /// soft_cap not reached → Cancelled, full refund claimable per address, escrow zeroed (INV-9).
    #[test]
    fun close_below_soft_cap_full_refund() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, 10_000, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 3_000, &clock);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(CAROL); // anyone can trigger close
        offering::close(&mut off, &dl, &clock, s.ctx());
        assert!(offering::status(&off) == offering::status_cancelled());

        s.next_tx(ALICE);
        let r1 = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(r1.value() == 2_000);
        assert!(offering::escrow_value(&off) == 3_000);
        coin::burn_for_testing(r1);

        s.next_tx(BOB);
        let r2 = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(r2.value() == 3_000);
        // After Cancelled: escrow = Σ unclaimed full refunds → zeroed once all claimed (INV-9)
        assert!(offering::escrow_value(&off) == 0);
        coin::burn_for_testing(r2);
        // No minting: ledger remains at zero
        assert!(rl::total_supply(&ledger) == 0);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Duplicate refund claim → EAlreadyClaimed.
    #[test, expected_failure(abort_code = 6009, location = lockstream::offering)]
    fun claim_refund_twice() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, 10_000, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ALICE);
        offering::close(&mut off, &dl, &clock, s.ctx());
        let c1 = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        coin::burn_for_testing(c1);
        let _c2 = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    /// Claim refund in Settled status → EWrongStatus (refund only available via Cancelled channel).
    #[test, expected_failure(abort_code = 6001, location = lockstream::offering)]
    fun claim_refund_on_settled() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ALICE);
        offering::close(&mut off, &dl, &clock, s.ctx());
        let _c = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    // === claim (§7.3-3 full allocation / oversubscription pro-rata) ===

    /// Full allocation (subscribed ≤ offered): full allocation per address, zero refund;
    /// withdraw_proceeds batched per accrued proceeds with platform fee deducted.
    #[test]
    fun full_allocation_and_proceeds() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        // fee_bps = 100 (1%)
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 100, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        // 20 + 30 lots = 50 ≤ 100 lots → full allocation
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 3_000, &clock);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(CAROL);
        offering::close(&mut off, &dl, &clock, s.ctx());
        assert!(offering::status(&off) == offering::status_settled());

        // Allocation preview = full allocation, zero refund
        let (alloc, refund) = offering::allocation_of(&off, ALICE);
        assert!(alloc == 200 && refund == 0);

        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 200);
        assert!(offering::has_claimed(&off, ALICE));
        assert!(offering::proceeds_accrued(&off) == 2_000);
        // Zero refund → escrow unchanged
        assert!(offering::escrow_value(&off) == 5_000);

        // Token object actually delivered to the contributing address
        s.next_tx(ALICE);
        let t = s.take_from_sender<Token<TEST_ASSET>>();
        assert!(t.value() == 200);
        s.return_to_sender(t);

        s.next_tx(BOB);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, BOB) == 300);
        assert!(offering::proceeds_accrued(&off) == 5_000);
        assert!(rl::total_supply(&ledger) == 500);

        // Issuer withdrawal: gross 5000, fee 1% = 50, net 4950; fee retained in escrow (§7.5)
        s.next_tx(ADMIN);
        let proceeds = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(proceeds.value() == 4_950);
        assert!(offering::proceeds_accrued(&off) == 0);
        assert!(offering::fee_reserved(&off) == 50);
        assert!(offering::escrow_value(&off) == 50);
        coin::burn_for_testing(proceeds);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Oversubscription pro-rata hand-calculated verification (ADR-012-1, floor division + accounting identity):
    /// 100 lots offered; ALICE/BOB/CAROL each subscribe 70 lots (7000 R), total 210 lots.
    /// Each allocated floor(70 × 100 / 210) = 33 lots = 330 T, retained 3300, refunded 3700.
    /// Σallocation 990 ≤ 1000 (INV-9 no over-issuance); Σretained 9900 + Σrefunded 11100 = Σcontributed 21000.
    #[test]
    fun oversubscription_pro_rata_hand_calculated() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 7_000, &clock);
        assert!(offering::total_subscribed(&off) == 21_000);
        assert!(offering::escrow_value(&off) == 21_000);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(DAVE);
        offering::close(&mut off, &dl, &clock, s.ctx());
        assert!(offering::status(&off) == offering::status_settled());

        // Allocation preview matches hand-calculated values
        let (alloc, refund) = offering::allocation_of(&off, ALICE);
        assert!(alloc == 330 && refund == 3_700);

        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 330);
        assert!(offering::escrow_value(&off) == 21_000 - 3_700);
        assert!(offering::proceeds_accrued(&off) == 3_300);
        // Refund Coin actually delivered to the contributing address
        s.next_tx(ALICE);
        let r = s.take_from_sender<Coin<SUI>>();
        assert!(r.value() == 3_700);
        coin::burn_for_testing(r);

        s.next_tx(BOB);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(CAROL);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());

        // Σallocation = 990 ≤ offered 1000 (INV-9); Σretained = 9900
        assert!(rl::total_supply(&ledger) == 990);
        assert!(offering::proceeds_accrued(&off) == 9_900);
        // Accounting identity: Σretained + Σrefunded = Σcontributed ⟺ after all refunds paid escrow = Σretained
        assert!(offering::escrow_value(&off) == 9_900);

        // fee_bps = 0: net = gross, escrow zeroed (INV-9 terminal state)
        s.next_tx(ADMIN);
        let proceeds = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(proceeds.value() == 9_900);
        assert!(offering::escrow_value(&off) == 0);
        assert!(offering::fee_reserved(&off) == 0);
        coin::burn_for_testing(proceeds);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Claim before close → EWrongStatus.
    #[test, expected_failure(abort_code = 6001, location = lockstream::offering)]
    fun claim_before_close() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        abort 0
    }

    /// Claim with no subscription record → ENoSubscription.
    #[test, expected_failure(abort_code = 6008, location = lockstream::offering)]
    fun claim_without_subscription() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(BOB);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        abort 0
    }

    /// Duplicate claim → EAlreadyClaimed.
    #[test, expected_failure(abort_code = 6009, location = lockstream::offering)]
    fun claim_twice() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ALICE);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        abort 0
    }

    /// KYC expires after subscription → claim rejected (kyc::EEntryExpired, entitlement preserved).
    #[test, expected_failure(abort_code = 3004, location = lockstream::kyc)]
    fun claim_with_expired_kyc_aborts() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(BOB);
        offering::close(&mut off, &dl, &clock, s.ctx());
        // Attempt claim after KYC expires
        clock.set_for_testing(EXPIRES);
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        abort 0
    }

    /// ADR-012-2 claim deferral: KYC expiry blocks claim; claimable for full allocation after renewal.
    #[test]
    fun claim_resumes_after_kyc_renewal() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, mut kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(BOB);
        offering::close(&mut off, &dl, &clock, s.ctx());

        // Record remains unclaimed while KYC is expired
        clock.set_for_testing(EXPIRES);
        assert!(!offering::has_claimed(&off, ALICE));

        // Issuer renews KYC → eligibility restored, deferred claim now possible
        s.next_tx(ADMIN);
        kyc::renew(&mut kyc_reg, ALICE, EXPIRES * 2, &clock, s.ctx());

        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == 200);
        assert!(offering::has_claimed(&off, ALICE));

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// §7.4 lockup schedule write: lockup (3333, 6667) bps splits 200 T → 66 + 134
    /// (rounding remainder merged into last tranche); transferable_balance unlocks computed live against Clock.
    #[test]
    fun claim_writes_lockup_schedule() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        let lockup = vector[
            offering::new_tranche(10_000, 3_333),
            offering::new_tranche(20_000, 6_667),
        ];
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 0, lockup, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ALICE);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());

        // Ledger credited 200, full amount locked (bps sum 10000 covers all)
        assert!(rl::balance_of(&ledger, ALICE) == 200);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 200);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 0);

        // First tranche unlocked: floor(200 × 3333 / 10000) = 66 transferable, remaining 134 locked
        clock.set_for_testing(10_000);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 134);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 66);

        // Second tranche unlocked (includes rounding remainder): full amount transferable
        clock.set_for_testing(20_000);
        assert!(cr::locked_amount(&registry, ALICE, &clock) == 0);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 200);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === cancel (Issuer, before Settled) ===

    /// Issuer cancels → Cancelled, full refund for all subscribers.
    #[test]
    fun cancel_then_full_refund() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);

        s.next_tx(ADMIN);
        offering::cancel(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(offering::status(&off) == offering::status_cancelled());

        s.next_tx(ALICE);
        let r = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(r.value() == 2_000);
        assert!(offering::escrow_value(&off) == 0);
        coin::burn_for_testing(r);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Non-Issuer cancel → ENotIssuer.
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun cancel_not_issuer() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        s.next_tx(ALICE);
        offering::cancel(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    /// Cancel after Settled → EWrongStatus (terminal state cannot be left, INV-15).
    #[test, expected_failure(abort_code = 6001, location = lockstream::offering)]
    fun cancel_after_settled() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ADMIN);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::cancel(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    // === withdraw_proceeds (§7.3-4) ===

    /// Non-Issuer withdrawal → ENotIssuer.
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun withdraw_proceeds_not_issuer() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ALICE);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        let _c = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    /// Withdrawal before Settled → EWrongStatus (Issuer cannot touch escrow before settlement, §7.5).
    #[test, expected_failure(abort_code = 6001, location = lockstream::offering)]
    fun withdraw_proceeds_before_settlement() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        s.next_tx(ADMIN);
        let _c = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    /// Settled but no claim has accrued proceeds → ENoProceeds (INV-9: proceeds corresponding to
    /// unclaimed allocations cannot be withdrawn, prevents escrow overdraft during KYC deferral).
    #[test, expected_failure(abort_code = 6013, location = lockstream::offering)]
    fun withdraw_proceeds_nothing_accrued() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ADMIN);
        offering::close(&mut off, &dl, &clock, s.ctx());
        let _c = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    /// OFF-M1 regression: splitting withdrawals must not leak the platform fee to Issuer net.
    /// fee_bps = 33; three claimants each accrue 3300 gross (oversubscribed 70/70/70 lots → 33
    /// lots = 3300 R each). ADMIN withdraws immediately after each claim, forcing 3 small
    /// withdrawals. Per-call flooring (old bug) would charge floor(3300·33/1e4)=10 each = 30
    /// total, leaking 2 units; cumulative accounting charges floor(9900·33/1e4)=32 exactly,
    /// independent of the split. Incremental fees: 10, 11, 11 (sum 32); nets: 3290, 3289, 3289.
    #[test]
    fun withdraw_proceeds_split_no_fee_leak() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 33, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 7_000, &clock);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(DAVE);
        offering::close(&mut off, &dl, &clock, s.ctx());

        // Claim + withdraw interleaved, forcing N=K=3 separate small withdrawals.
        // gross_withdrawn_total and fee_reserved track cumulative floored fee after each call.
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p1 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p1.value() == 3_290); // 3300 - 10
        assert!(offering::gross_withdrawn_total(&off) == 3_300);
        assert!(offering::fee_reserved(&off) == 10);
        coin::burn_for_testing(p1);

        s.next_tx(BOB);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p2 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p2.value() == 3_289); // 3300 - 11
        assert!(offering::gross_withdrawn_total(&off) == 6_600);
        assert!(offering::fee_reserved(&off) == 21);
        coin::burn_for_testing(p2);

        s.next_tx(CAROL);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p3 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p3.value() == 3_289); // 3300 - 11
        coin::burn_for_testing(p3);

        // Total gross = 9900; cumulative fee floored ONCE = floor(9900·33/1e4) = 32 (not 30).
        assert!(offering::gross_withdrawn_total(&off) == 9_900);
        assert!(offering::fee_reserved(&off) == 32);
        // Σ net = 3290 + 3289 + 3289 = 9868 = total_gross - fee_reserved (no leak).
        assert!(3_290 + 3_289 + 3_289 == 9_900 - offering::fee_reserved(&off));
        // INV-9: escrow holds exactly the reserved fee; no proceeds remain.
        assert!(offering::escrow_value(&off) == 32);
        assert!(offering::proceeds_accrued(&off) == 0);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Single-withdrawal equivalence: one big withdrawal over the same cumulative gross yields the
    /// same floored fee (regression for the cumulative form vs. the original per-call form).
    /// 9900 gross, fee_bps = 33 → fee_reserved = floor(9900·33/1e4) = 32, net = 9868.
    #[test]
    fun withdraw_proceeds_single_withdrawal_equivalence() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 33, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 7_000, &clock);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(DAVE);
        offering::close(&mut off, &dl, &clock, s.ctx());

        // All claim first; ADMIN withdraws once over the summed gross.
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(BOB);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(CAROL);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert!(offering::proceeds_accrued(&off) == 9_900);

        s.next_tx(ADMIN);
        let p = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p.value() == 9_868); // 9900 - floor(9900·33/1e4) = 9900 - 32
        assert!(offering::gross_withdrawn_total(&off) == 9_900);
        assert!(offering::fee_reserved(&off) == 32);
        coin::burn_for_testing(p);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// INV-9 conservation across a split-withdrawal sequence: after all (oversubscribed) refunds
    /// are claimed and all proceeds withdrawn across multiple calls, escrow holds exactly
    /// fee_reserved and proceeds_accrued is zero (escrow never goes negative; the cumulative fee
    /// is the only residual). 70/70/70 lots → 33 lots each, refund 3700 each; fee_bps = 33.
    #[test]
    fun withdraw_proceeds_split_inv9_conservation() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 33, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 7_000, &clock);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(DAVE);
        offering::close(&mut off, &dl, &clock, s.ctx());

        // Interleave claim (refunds excess to claimant) and per-claim withdrawal of proceeds.
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        coin::burn_for_testing(offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx()));
        s.next_tx(BOB);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        coin::burn_for_testing(offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx()));
        s.next_tx(CAROL);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        coin::burn_for_testing(offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx()));

        // Refund coins were public_transferred to each claimant on claim; burn them off.
        s.next_tx(ALICE);
        coin::burn_for_testing(s.take_from_sender<Coin<SUI>>());
        s.next_tx(BOB);
        coin::burn_for_testing(s.take_from_sender<Coin<SUI>>());
        s.next_tx(CAROL);
        coin::burn_for_testing(s.take_from_sender<Coin<SUI>>());

        // INV-9 terminal: escrow == fee_reserved (only the cumulative fee remains), proceeds == 0.
        assert!(offering::proceeds_accrued(&off) == 0);
        assert!(offering::escrow_value(&off) == offering::fee_reserved(&off));
        assert!(offering::fee_reserved(&off) == 32);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Boundary fee_bps = 0 across multiple withdrawals: fee_reserved stays 0 and every net == gross.
    #[test]
    fun withdraw_proceeds_split_fee_bps_zero() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 7_000, &clock);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(DAVE);
        offering::close(&mut off, &dl, &clock, s.ctx());

        // Each gross slice = 3300; fee_bps = 0 → net == gross every call, fee_reserved stays 0.
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p1 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p1.value() == 3_300);
        assert!(offering::fee_reserved(&off) == 0);
        coin::burn_for_testing(p1);

        s.next_tx(BOB);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p2 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p2.value() == 3_300);
        assert!(offering::fee_reserved(&off) == 0);
        coin::burn_for_testing(p2);

        assert!(offering::gross_withdrawn_total(&off) == 6_600);
        assert!(offering::fee_reserved(&off) == 0);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Boundary fee_bps = 10000 across multiple withdrawals: fee_reserved == total_gross, every
    /// net == 0, no underflow (fee == gross each call).
    #[test]
    fun withdraw_proceeds_split_fee_bps_full() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, false, 10_000, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, BOB, 7_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, CAROL, 7_000, &clock);

        clock.set_for_testing(CLOSE_AT);
        s.next_tx(DAVE);
        offering::close(&mut off, &dl, &clock, s.ctx());

        // Each gross slice = 3300; fee_bps = 10000 → fee == gross, net == 0 every call.
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p1 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p1.value() == 0);
        assert!(offering::fee_reserved(&off) == 3_300);
        coin::burn_for_testing(p1);

        s.next_tx(BOB);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p2 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p2.value() == 0);
        assert!(offering::fee_reserved(&off) == 6_600);
        coin::burn_for_testing(p2);

        s.next_tx(CAROL);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        let p3 = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(p3.value() == 0);
        coin::burn_for_testing(p3);

        // fee_reserved == total_gross; escrow still holds it all (nothing disbursed as net).
        assert!(offering::gross_withdrawn_total(&off) == 9_900);
        assert!(offering::fee_reserved(&off) == 9_900);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === D7 global pause (§10, freezes all operations) ===

    /// Subscribe under global pause (visible in next epoch under current-epoch semantics) → EGloballyPaused.
    #[test, expected_failure(abort_code = 6010, location = lockstream::offering)]
    fun subscribe_rejected_when_globally_paused() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, mut dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        abort 0
    }

    /// Claim under global pause → EGloballyPaused (frozen even after Settled).
    #[test, expected_failure(abort_code = 6010, location = lockstream::offering)]
    fun claim_rejected_when_globally_paused() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(BOB);
        offering::close(&mut off, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        s.next_tx(ALICE);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        abort 0
    }

    /// D-2: Issuer cancel under global pause → EGloballyPaused (pause freezes all operations,
    /// including Issuer-side administrative actions).
    #[test, expected_failure(abort_code = 6010, location = lockstream::offering)]
    fun cancel_rejected_when_globally_paused() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, _kyc_reg, mut dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        offering::cancel(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    /// D-2: Issuer withdraw_proceeds under global pause → EGloballyPaused
    /// (accrued proceeds cannot be disbursed during the pause period either).
    #[test, expected_failure(abort_code = 6010, location = lockstream::offering)]
    fun withdraw_proceeds_rejected_when_globally_paused() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ALICE);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ADMIN);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        let _c = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }

    // === freeze table (D-1 / O-1: asset preservation, §5.5 / ADR-009) ===

    /// D-1: frozen address subscribe → ESubscriberFrozen (checked before KYC,
    /// freeze causes immediate rejection, INV-13 subscribe entry point).
    #[test, expected_failure(abort_code = 6015, location = lockstream::offering)]
    fun subscribe_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        abort 0
    }

    /// D-1 positive case: subscription eligibility restored after unfreeze (freeze only effective while in table, no residual state).
    #[test]
    fun subscribe_after_unfreeze_succeeds() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_default_offering(&registry, &clock, s.ctx());
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        cr::unfreeze_address(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        assert!(offering::subscription_of(&off, ALICE) == 2_000);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// O-1: frozen after subscription → withdraw_subscription blocked and deferred
    /// (ESubscriberFrozen, asset preservation: funds remain in escrow during compliance handling).
    #[test, expected_failure(abort_code = 6015, location = lockstream::offering)]
    fun withdraw_subscription_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, SOFT_CAP, true, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        s.next_tx(ADMIN);
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        let _c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 1_000, &clock, s.ctx());
        abort 0
    }

    /// O-1: frozen after Cancelled → claim_refund blocked and deferred (ESubscriberFrozen,
    /// same semantics as dividend claim 7002; refund amount remains in escrow, claimable after unfreeze).
    #[test, expected_failure(abort_code = 6015, location = lockstream::offering)]
    fun claim_refund_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, dl) = setup(&mut s, &clock);
        create_offering_with(&registry, MIN, MAX, 10_000, false, 0, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, ALICE, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ADMIN);
        offering::close(&mut off, &dl, &clock, s.ctx());
        assert!(offering::status(&off) == offering::status_cancelled());
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        let _c = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }
}
