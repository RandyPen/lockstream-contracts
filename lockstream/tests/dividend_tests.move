/// §8 Dividend module unit tests: full live path via test_scenario
/// (issuance::create_asset → kyc attest → compliance_registry::mint to seed
/// initial positions → distribute / claim).
///
/// Coverage: single-round / multi-round dividend manual-math verification
/// (including integer-division truncation dust retained in escrow, INV-2),
/// two dividend assets coexisting, non-Issuer distribute rejected, zero
/// register total-supply / zero amount abort, no-KYC / expired / frozen
/// claim rejected but claimable continues to accrue (§8.2 eligibility–claim
/// decoupling), full catch-up claim after KYC renewal, distribute/claim
/// rejected under global pause (D7; note deny_list v2 pause takes effect
/// from the next epoch under "current epoch" semantics), claim-then-
/// distribute-then-claim (checkpoint), and dividend isolation across
/// register balance changes (late entrants do not share earlier rounds).
#[test_only]
module lockstream::dividend_tests {
    use sui::clock::{Self, Clock};
    use sui::coin::{Self, Coin};
    use sui::deny_list::{Self, DenyList};
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::dividend;
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::test_asset::TEST_ASSET;

    /// Deployer = initial Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    const ALICE: address = @0xA1;
    const BOB: address = @0xB0;
    /// Address with no KYC
    const CAROL: address = @0xCA;

    const HK: u16 = 344;
    const EXPIRES: u64 = 1_000_000_000;

    /// Dividend asset marker types (plain Coin; §8: dividend assets do not need the token mode)
    public struct USD has drop {}
    public struct EUR has drop {}
    /// DIV-M1 a coin type deliberately NOT whitelisted by setup (used to test the distribute gate)
    public struct GBP has drop {}

    /// DIV-M1 distinct marker types for the whitelist-cap test. setup whitelists USD + EUR
    /// (2 of the 16 slots); these 14 fill the whitelist to MAX_DIVIDEND_ASSETS, then a 15th
    /// (W14) whitelist must abort with EDividendAssetCapExceeded.
    public struct W00 has drop {}
    public struct W01 has drop {}
    public struct W02 has drop {}
    public struct W03 has drop {}
    public struct W04 has drop {}
    public struct W05 has drop {}
    public struct W06 has drop {}
    public struct W07 has drop {}
    public struct W08 has drop {}
    public struct W09 has drop {}
    public struct W10 has drop {}
    public struct W11 has drop {}
    public struct W12 has drop {}
    public struct W13 has drop {}
    public struct W14 has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): KycRegistry singleton + create_asset;
    /// tx2 (ADMIN): register issuer, attest ADMIN/ALICE/BOB (CAROL skipped);
    /// tx3 (@0x0): DenyList singleton (framework asserts system-address creation);
    /// tx4 (ADMIN): take out four shared objects. Sender = ADMIN at end.
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (ComplianceRegistry<TEST_ASSET>, RightsLedger<TEST_ASSET>, KycRegistry, DenyList) {
        kyc::init_for_testing(s.ctx());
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
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ADMIN, b"id-admin", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, BOB, b"id-bob", HK, 0, EXPIRES, clock, s.ctx());

        s.next_tx(@0x0);
        deny_list::create_for_testing(s.ctx());

        s.next_tx(ADMIN);
        let registry = s.take_shared<ComplianceRegistry<TEST_ASSET>>();
        let mut ledger = s.take_shared<RightsLedger<TEST_ASSET>>();
        let dl = s.take_shared<DenyList>();
        // DIV-M1: Guardian (= ADMIN, the deployer) whitelists the dividend coin types these
        // tests distribute, so dividend::distribute passes its whitelist gate. Tests that assert
        // the whitelist gate itself (distribute_non_whitelisted_aborts) skip setup's whitelisting
        // by using a non-whitelisted type.
        dividend::whitelist_dividend_token<TEST_ASSET, USD>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, EUR>(&registry, &mut ledger, s.ctx());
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

    /// Distribute (USD): mint dividend asset Coin inside the test, then exercise the full dividend::distribute live path.
    fun distribute_usd(
        registry: &ComplianceRegistry<TEST_ASSET>,
        ledger: &mut RightsLedger<TEST_ASSET>,
        dl: &DenyList,
        amount: u64,
        clock: &Clock,
        s: &mut Scenario,
    ) {
        let payment = coin::mint_for_testing<USD>(amount, s.ctx());
        dividend::distribute<TEST_ASSET, USD>(registry, ledger, dl, payment, clock, s.ctx());
    }

    fun claim_usd(
        registry: &ComplianceRegistry<TEST_ASSET>,
        ledger: &mut RightsLedger<TEST_ASSET>,
        kyc_reg: &KycRegistry,
        dl: &DenyList,
        clock: &Clock,
        s: &mut Scenario,
    ) {
        dividend::claim<TEST_ASSET, USD>(registry, ledger, kyc_reg, dl, clock, s.ctx());
    }

    /// Take the freshly claimed Coin<USD> from sender's wallet and assert its value (then destroy it).
    fun assert_claimed_usd(s: &mut Scenario, who: address, expected: u64) {
        s.next_tx(who);
        let payout = s.take_from_sender<Coin<USD>>();
        assert!(payout.burn_for_testing() == expected);
    }

    // === Single-round dividend: manual-math verification + dust retention (§8.1 / §8.3 INV-2) ===

    /// Supply 700 (ALICE 600 / BOB 100), distribute 1000 USD:
    /// index delta = 1000×1e12/700 = 1_428_571_428_571 (truncated);
    /// ALICE claimable ⌊600×Δ/1e12⌋ = 857, BOB = 142, dust 1 retained in escrow.
    #[test]
    fun single_round_manual_math_with_dust() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 100, BOB, &clock, s.ctx());

        // distribute in its own transaction so we can assert exactly 1 event (DividendDistributed)
        s.next_tx(ADMIN);
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        let effects = s.next_tx(ADMIN);
        assert!(effects.num_user_events() == 1);

        // Manual-math verification of the index and claimable amounts
        assert!(rl::acc_per_share<TEST_ASSET, USD>(&ledger) == 1_428_571_428_571);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 857);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, BOB) == 142);
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 1000);

        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        let effects = s.next_tx(ALICE);
        assert!(effects.num_user_events() == 1); // DividendClaimed event
        assert_claimed_usd(&mut s, ALICE, 857);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 0);

        s.next_tx(BOB);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, BOB, 142);

        // Dust retained in escrow, rolled into the next distribution (INV-2, not withdrawable)
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 1);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === Multi-round dividend: pending accumulates across rounds (ADR-013 unlimited rounds) ===

    /// Supply 1000 (600/400), two rounds 1000 + 500: ALICE accumulates 900, BOB 600;
    /// escrow reaches zero after all claims (exact-division scenario, no dust).
    #[test]
    fun multi_round_accumulates() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        distribute_usd(&registry, &mut ledger, &dl, 500, &clock, &mut s);

        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 900);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, BOB) == 600);

        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ALICE, 900);
        s.next_tx(BOB);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, BOB, 600);
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 0);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === Two dividend assets coexist (§8.1 per-R independent index) ===

    /// USD and EUR each distributed for one round: index, pending, and escrow are fully isolated;
    /// claiming one asset does not affect the claimable amount of the other.
    #[test]
    fun two_dividend_assets_coexist() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        let eur = coin::mint_for_testing<EUR>(2000, s.ctx());
        dividend::distribute<TEST_ASSET, EUR>(&registry, &mut ledger, &dl, eur, &clock, s.ctx());

        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 600);
        assert!(dividend::claimable<TEST_ASSET, EUR>(&ledger, ALICE) == 1200);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, BOB) == 400);
        assert!(dividend::claimable<TEST_ASSET, EUR>(&ledger, BOB) == 800);

        // Claim USD first: EUR claimable amount must be unaffected
        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ALICE, 600);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 0);
        assert!(dividend::claimable<TEST_ASSET, EUR>(&ledger, ALICE) == 1200);

        s.next_tx(ALICE);
        dividend::claim<TEST_ASSET, EUR>(&registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        s.next_tx(ALICE);
        let payout = s.take_from_sender<Coin<EUR>>();
        assert!(payout.burn_for_testing() == 1200);

        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 400);
        assert!(rl::escrow_value<TEST_ASSET, EUR>(&ledger) == 800);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === Distribute pre-condition checks (§8.5 / §11.2) ===

    /// Non-Issuer distribute → compliance_registry::ENotIssuer.
    #[test, expected_failure(abort_code = 2000, location = lockstream::compliance_registry)]
    fun distribute_unauthorized() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        s.next_tx(ALICE);
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        abort 0
    }

    /// Distribute when register total supply is zero → rights_ledger::EZeroTotalSupply
    /// (§11.2 fail loud — funds must not be swallowed silently).
    #[test, expected_failure(abort_code = 4003, location = lockstream::rights_ledger)]
    fun distribute_zero_total_supply_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, mut ledger, _kyc_reg, dl) = setup(&mut s, &clock);
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        abort 0
    }

    /// Distribute with zero amount → dividend::EZeroDistribution.
    #[test, expected_failure(abort_code = 7000, location = lockstream::dividend)]
    fun distribute_zero_amount_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 0, &clock, &mut s);
        abort 0
    }

    // === Eligibility–claim decoupling (§8.2: accrual ignores KYC, claim is gated) ===

    /// Holder with no KYC (written directly to register): claimable accrues normally, claim → kyc::EEntryNotFound.
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun claim_without_kyc_rejected_but_accrues() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        // CAROL has no KYC: the live mint path would reject her; write directly to the register to simulate a historical position
        rl::credit(&mut ledger, CAROL, 400);
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);

        // Accrual proceeds normally (the claimable view applies no KYC filter, §8.2)
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, CAROL) == 400);

        s.next_tx(CAROL);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        abort 0
    }

    /// Holder with expired KYC: claimable accrues normally, claim → kyc::EEntryExpired.
    #[test, expected_failure(abort_code = 3004, location = lockstream::kyc)]
    fun claim_with_expired_kyc_rejected_but_accrues() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        // Distribute after expiry: accrual does not check KYC
        clock.set_for_testing(EXPIRES);
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 600);

        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        abort 0
    }

    /// Frozen holder: claimable accrues normally, claim → dividend::EClaimerFrozen
    /// (ADR-009, claim deferred until unfrozen).
    #[test, expected_failure(abort_code = 7002, location = lockstream::dividend)]
    fun claim_while_frozen_rejected_but_accrues() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 600);

        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        abort 0
    }

    /// Two rounds of dividend accrue normally during KYC expiry; after renewal (restoration)
    /// the holder can claim the full accumulated amount in one go (§8.2
    /// "claimable after restoration — no entitled amount lost").
    #[test]
    fun claim_full_amount_after_kyc_renewed() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);

        // ALICE's KYC expires; one more round distributed during expiry: pending is retained and continues to accrue
        clock.set_for_testing(EXPIRES);
        distribute_usd(&registry, &mut ledger, &dl, 500, &clock, &mut s);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 900);

        // Issuer renews KYC (renewal = restoration, §5.4)
        s.next_tx(ADMIN);
        let mut kyc_reg = kyc_reg;
        kyc::renew(&mut kyc_reg, ALICE, 2 * EXPIRES, &clock, s.ctx());

        // Claim full accumulated amount after restoration
        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ALICE, 900);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// End-to-end pin on revocation-then-restore semantics (§5.5 re-KYC):
    /// revoke → re-attest with same identity (overwrites revoked entry) →
    /// is_eligible restored → dividend pending accrued during revocation is
    /// not lost; full amount claimable in one catch-up after restoration
    /// (§8.2 eligibility–claim decoupling).
    #[test]
    fun claim_full_amount_after_revoke_and_reattest() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, mut kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);

        // Revoke ALICE's KYC; distribute one more round during revocation: pending accrues normally (§8.2)
        s.next_tx(ADMIN);
        kyc::revoke(&mut kyc_reg, ALICE, &clock, s.ctx());
        let open = open_requirement();
        assert!(!kyc::is_eligible(&kyc_reg, ALICE, &open, &clock));
        distribute_usd(&registry, &mut ledger, &dl, 500, &clock, &mut s);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 900);

        // Re-KYC: attest overwrites the revoked entry (same identity), eligibility restored
        s.next_tx(ADMIN);
        kyc::attest(
            &mut kyc_reg, ALICE, b"id-alice", HK, 0, EXPIRES, &clock, s.ctx(),
        );
        assert!(kyc::is_eligible(&kyc_reg, ALICE, &open, &clock));

        // Dividend pending not lost; claim full amount after restoration
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 900);
        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ALICE, 900);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === Global pause (D7 / §10: freezes all operations) ===

    /// Pause takes effect (visible from the next epoch under current-epoch semantics); distribute → EGloballyPaused.
    #[test, expected_failure(abort_code = 7005, location = lockstream::dividend)]
    fun distribute_blocked_by_global_pause() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        abort 0
    }

    /// Pause takes effect; claim → EGloballyPaused (pending unaffected; claimable after pause is lifted).
    #[test, expected_failure(abort_code = 7005, location = lockstream::dividend)]
    fun claim_blocked_by_global_pause() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        abort 0
    }

    // === Checkpoint correctness (§8.1 piggyback settlement) ===

    /// Claim, then distribute again, then claim again: the second claim covers only the new round's entitlement (checkpoint has advanced; no double-counting).
    #[test]
    fun claim_then_distribute_then_claim() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);

        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ALICE, 600);

        s.next_tx(ADMIN);
        distribute_usd(&registry, &mut ledger, &dl, 500, &clock, &mut s);
        // ALICE has only the new round's 300; BOB has 600 across two rounds
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 300);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, BOB) == 600);

        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ALICE, 300);
        s.next_tx(BOB);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, BOB, 600);
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 0);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Duplicate claim (pending already zeroed) → ENothingToClaim
    /// (§11.2 fail-closed face of claim idempotency).
    #[test, expected_failure(abort_code = 7001, location = lockstream::dividend)]
    fun claim_twice_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);
        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        abort 0
    }

    /// Register balance changes between two rounds (additional mint to existing holder + late entrant):
    /// round one settles against the old balance (piggyback settlement, INV-4); the late entrant
    /// receives no share of round one — dividends do not cross-contaminate rounds.
    #[test]
    fun balance_change_between_rounds_no_crosstalk() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);

        // Round 1: A 600 / B 400, distribute 1000 → A 600, B 400
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 600, ALICE, &clock, s.ctx());
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 400, BOB, &clock, s.ctx());
        distribute_usd(&registry, &mut ledger, &dl, 1000, &clock, &mut s);

        // Balance change: ADMIN enters late with 1000 (total supply becomes 2000; piggyback settlement runs before mint is written)
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ADMIN, &clock, s.ctx());
        // Late entrant receives no share of round one
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ADMIN) == 0);

        // Round 2: distribute 2000, +1 per share → A +600, B +400, ADMIN +1000
        distribute_usd(&registry, &mut ledger, &dl, 2000, &clock, &mut s);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ALICE) == 1200);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, BOB) == 800);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, ADMIN) == 1000);

        s.next_tx(ALICE);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ALICE, 1200);
        s.next_tx(BOB);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, BOB, 800);
        s.next_tx(ADMIN);
        claim_usd(&registry, &mut ledger, &kyc_reg, &dl, &clock, &mut s);
        assert_claimed_usd(&mut s, ADMIN, 1000);
        // Total conservation: 1000 + 2000 fully claimed, no cross-contamination and no residual (exact-division scenario)
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 0);

        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    // === DIV-M1: Guardian-curated dividend-token whitelist + MAX cap ===

    /// distribute of a coin type that is NOT on the whitelist aborts with
    /// dividend::EDividendTokenNotWhitelisted (GBP is never whitelisted by setup).
    #[test, expected_failure(abort_code = 7006, location = lockstream::dividend)]
    fun distribute_non_whitelisted_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());
        let payment = coin::mint_for_testing<GBP>(1000, s.ctx());
        dividend::distribute<TEST_ASSET, GBP>(&registry, &mut ledger, &dl, payment, &clock, s.ctx());
        abort 0
    }

    /// Non-Guardian caller of whitelist_dividend_token aborts with the Guardian-role error
    /// (compliance_registry::ENotGuardian = 2002). ALICE is not the Guardian.
    #[test, expected_failure(abort_code = 2002, location = lockstream::compliance_registry)]
    fun whitelist_by_non_guardian_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        s.next_tx(ALICE);
        dividend::whitelist_dividend_token<TEST_ASSET, GBP>(&registry, &mut ledger, s.ctx());
        teardown(registry, ledger, kyc_reg, dl);
        clock.destroy_for_testing();
        s.end();
    }

    /// Guardian whitelists GBP → distribute<T, GBP> then succeeds; Guardian unwhitelists GBP →
    /// a subsequent distribute<T, GBP> aborts again with EDividendTokenNotWhitelisted.
    #[test, expected_failure(abort_code = 7006, location = lockstream::dividend)]
    fun whitelist_then_unwhitelist_distribute_lifecycle() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl) = setup(&mut s, &clock);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1000, ALICE, &clock, s.ctx());

        // Guardian (ADMIN) whitelists GBP → distribute succeeds (registers GBP, advances index)
        s.next_tx(ADMIN);
        dividend::whitelist_dividend_token<TEST_ASSET, GBP>(&registry, &mut ledger, s.ctx());
        let payment = coin::mint_for_testing<GBP>(1000, s.ctx());
        dividend::distribute<TEST_ASSET, GBP>(&registry, &mut ledger, &dl, payment, &clock, s.ctx());
        assert!(dividend::claimable<TEST_ASSET, GBP>(&ledger, ALICE) == 1000);

        // Guardian unwhitelists GBP → next distribute<GBP> must abort with EDividendTokenNotWhitelisted
        dividend::unwhitelist_dividend_token<TEST_ASSET, GBP>(&registry, &mut ledger, s.ctx());
        let payment2 = coin::mint_for_testing<GBP>(500, s.ctx());
        dividend::distribute<TEST_ASSET, GBP>(&registry, &mut ledger, &dl, payment2, &clock, s.ctx());
        abort 0
    }

    /// MAX cap: setup already whitelists USD + EUR (2 / 16 slots). Whitelist 14 more distinct
    /// types to fill the whitelist to MAX_DIVIDEND_ASSETS (16); the 15th additional whitelist
    /// (W14, the 17th overall) must abort with rights_ledger::EDividendAssetCapExceeded — no
    /// new distributable coin type can be authorized beyond the cap.
    #[test, expected_failure(abort_code = 4005, location = lockstream::rights_ledger)]
    fun whitelist_beyond_max_aborts() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, mut ledger, _kyc_reg, _dl) = setup(&mut s, &clock);
        s.next_tx(ADMIN);
        // USD + EUR already whitelisted by setup → 2 slots used; add 14 → whitelist full at 16
        dividend::whitelist_dividend_token<TEST_ASSET, W00>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W01>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W02>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W03>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W04>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W05>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W06>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W07>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W08>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W09>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W10>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W11>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W12>(&registry, &mut ledger, s.ctx());
        dividend::whitelist_dividend_token<TEST_ASSET, W13>(&registry, &mut ledger, s.ctx()); // 16th
        // 17th must abort: whitelist already at MAX_DIVIDEND_ASSETS
        dividend::whitelist_dividend_token<TEST_ASSET, W14>(&registry, &mut ledger, s.ctx());
        abort 0
    }
}
