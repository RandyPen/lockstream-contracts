/// Phase 1 end-to-end integration tests (§4–§8 full-chain path, test_scenario real path).
///
/// Main flow (e2e_full_lifecycle, single continuous scenario):
/// issuance::create_asset (native mode) → kyc attest three user classes (HK retail /
/// HK professional identity dual-address / US) → create_offering (Reg S: blocked includes
/// US + soft_cap + per-identity quota + two-tranche lockup) → multi-user subscribe
/// (identity dual-address aggregated exactly to max boundary) → close over-subscribed
/// pro-rata → claim (register / lock table / refund manual verification) →
/// withdraw_proceeds → post-unlock true token::transfer + rule approval flow →
/// distribute dividend (locked balance accrues interest as normal) → each user claims
/// dividend (manual verification) → Guardian force_reissue lost-key recovery (balance +
/// pending + lockup tranches migrated, new address receives dividend, old address becomes
/// dead account) → INV-1 full-form reconciliation (total Token objects = Σ active register
/// balances + retired, including dead Tokens) → global pause on/off and post-resume
/// dividend distribution and full claim.
///
/// Abort paths split into companion test cases (test_scenario aborts exactly once):
/// - e2e_us_subscriber_blocked_by_reg_s: US jurisdiction subscription rejected by Reg S
///   config (kyc 3005);
/// - e2e_transfer_during_lockup_rejected: true transfer flow rejected by rule during
///   lockup period (INV-5, rules 5004);
/// - e2e_dead_token_transfer_rejected_after_reissue: after force-reissue, old address
///   (KYC valid, not frozen) holding dead Token rejected by true transfer (INV-12,
///   rules 5004);
/// - e2e_offering_claim_frozen_rejected: IPO claim deferred for frozen address (INV-13,
///   compliance_registry 2008, via mint_internal);
/// - e2e_withdraw_subscription_blocked_when_paused /
///   e2e_claim_refund_blocked_when_paused: D7 global pause coverage supplement (offering
///   6010; subscribe/claim/distribute/dividend claim pause rejections already covered by
///   offering_tests / dividend_tests).
///
/// The Coin<T> protocol-level interception under global pause is validator behavior on
/// transaction inputs; test_scenario does not simulate it. This file asserts the same
/// predicate queried by the protocol
/// (deny_list_v2_is_global_pause_enabled_current_epoch) is visible after epoch advance.
#[test_only]
module lockstream::e2e_tests {
    use sui::clock::{Self, Clock};
    use sui::coin::{Self, Coin};
    use sui::deny_list::{Self, DenyList};
    use sui::sui::SUI;
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::{Self, Token, TokenPolicy};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::dividend;
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::offering::{Self, Offering, Tranche};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::rules;
    use lockstream::test_asset::TEST_ASSET;

    /// Deployer = Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    /// HK retail (class 0), identity id-retail
    const RETAIL: address = @0xA1;
    /// HK professional (class 1), identity id-pro address 1
    const PRO: address = @0xB1;
    /// HK professional (class 1), identity id-pro address 2 (identity dual-address subscription)
    const PRO_ALT: address = @0xB2;
    /// US jurisdiction (class 1) — Reg S blocked validation
    const US_USER: address = @0x05;
    /// Lost-key recovery new address (same identity id-pro, ADR-009)
    const NEW_ADDR: address = @0xC1;

    const HK: u16 = 344;
    const US: u16 = 840;
    const EXPIRES: u64 = 1_000_000_000;

    // Issuance window and unlock timestamps
    const OPEN_AT: u64 = 1_000;
    const CLOSE_AT: u64 = 2_000;
    const UNLOCK1: u64 = 10_000;
    const UNLOCK2: u64 = 20_000;

    // Issuance scale: 100 lots × 10 T = 1000 T, 100 R/lot (full subscription consideration 10_000 R)
    const OFFERED: u64 = 1_000;
    const PRICE: u64 = 100;
    const LOT: u64 = 10;
    const MIN_PER_ID: u64 = 1_000;
    const MAX_PER_ID: u64 = 8_000;
    const SOFT_CAP: u64 = 2_000;

    /// Dividend asset marker type (plain Coin, §8)
    public struct USD has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// CA-1 / §7: Reg S compatible = issuance-level blocked includes US, retail may participate (min_class 0).
    fun reg_s_requirement(): Requirement {
        kyc::new_requirement(vector[US], vector[], 0)
    }

    /// §7.4 two-tranche unlock schedule: UNLOCK1 / UNLOCK2 each 50%.
    fun two_tranche_lockup(): vector<Tranche> {
        vector[offering::new_tranche(UNLOCK1, 5_000), offering::new_tranche(UNLOCK2, 5_000)]
    }

    /// tx1 (ADMIN): KycRegistry singleton + create_asset (native mode, asset-level open
    /// Requirement — Reg S restriction configured at issuance level); tx2 (@0x0): DenyList;
    /// tx3 (ADMIN): register issuer and attest five users (PRO / PRO_ALT / NEW_ADDR
    /// share identity id-pro), take all shared objects.
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (
        ComplianceRegistry<TEST_ASSET>,
        RightsLedger<TEST_ASSET>,
        KycRegistry,
        DenyList,
        TokenPolicy<TEST_ASSET>,
    ) {
        kyc::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<TEST_ASSET>(),
            0,
            b"TST",
            b"Test Asset",
            b"e2e test asset",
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
        kyc::attest(&mut kyc_reg, RETAIL, b"id-retail", HK, 0, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, PRO, b"id-pro", HK, 1, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, PRO_ALT, b"id-pro", HK, 1, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, US_USER, b"id-us", US, 1, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, NEW_ADDR, b"id-pro", HK, 1, EXPIRES, clock, s.ctx());

        let registry = s.take_shared<ComplianceRegistry<TEST_ASSET>>();
        let ledger = s.take_shared<RightsLedger<TEST_ASSET>>();
        let dl = s.take_shared<DenyList>();
        let policy = s.take_shared<TokenPolicy<TEST_ASSET>>();
        (registry, ledger, kyc_reg, dl, policy)
    }

    fun teardown(
        registry: ComplianceRegistry<TEST_ASSET>,
        ledger: RightsLedger<TEST_ASSET>,
        kyc_reg: KycRegistry,
        dl: DenyList,
        policy: TokenPolicy<TEST_ASSET>,
    ) {
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(dl);
        ts::return_shared(policy);
    }

    /// Reg S configured offering (caller must be in an ADMIN = Issuer transaction).
    fun create_reg_s_offering(
        registry: &ComplianceRegistry<TEST_ASSET>,
        soft_cap: u64,
        allow_withdrawal: bool,
        lockup: vector<Tranche>,
        clock: &Clock,
        ctx: &mut TxContext,
    ) {
        offering::create_offering<TEST_ASSET, SUI>(
            registry,
            reg_s_requirement(),
            OPEN_AT,
            CLOSE_AT,
            OFFERED,
            PRICE,
            LOT,
            MIN_PER_ID,
            MAX_PER_ID,
            soft_cap,
            allow_withdrawal,
            0,
            lockup,
            clock,
            ctx,
        );
    }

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

    /// Full true transfer: sender signs → split → token::transfer emits ActionRequest →
    /// rules::verify_transfer → token::confirm_request → change kept.
    fun do_transfer(
        s: &mut Scenario,
        policy: &TokenPolicy<TEST_ASSET>,
        registry: &ComplianceRegistry<TEST_ASSET>,
        ledger: &mut RightsLedger<TEST_ASSET>,
        kyc_reg: &KycRegistry,
        clock: &Clock,
        sender: address,
        recipient: address,
        amount: u64,
    ) {
        s.next_tx(sender);
        let mut token = s.take_from_sender<Token<TEST_ASSET>>();
        let part = token.split(amount, s.ctx());
        let mut request = token::transfer(part, recipient, s.ctx());
        rules::verify_transfer(policy, registry, ledger, kyc_reg, &mut request, clock, s.ctx());
        let (_action, _amount, _sender, _recipient) =
            token::confirm_request(policy, request, s.ctx());
        token.keep(s.ctx());
    }

    /// Claim dividend and assert gross payout amount (USD).
    fun claim_dividend_and_assert(
        s: &mut Scenario,
        registry: &ComplianceRegistry<TEST_ASSET>,
        ledger: &mut RightsLedger<TEST_ASSET>,
        kyc_reg: &KycRegistry,
        dl: &DenyList,
        clock: &Clock,
        addr: address,
        expected: u64,
    ) {
        s.next_tx(addr);
        dividend::claim<TEST_ASSET, USD>(registry, ledger, kyc_reg, dl, clock, s.ctx());
        s.next_tx(addr);
        let payout = s.take_from_sender<Coin<USD>>();
        assert!(payout.burn_for_testing() == expected);
    }

    /// Take the refund Coin<SUI> just received in addr's wallet and assert the amount (then destroy).
    fun assert_refund(s: &mut Scenario, addr: address, expected: u64) {
        s.next_tx(addr);
        let r = s.take_from_sender<Coin<SUI>>();
        assert!(r.burn_for_testing() == expected);
    }

    /// INV-1 full-form object-side view: enumerate all Token<TEST_ASSET> objects
    /// owned by addr and sum their values (including dead Token objects after force-reissue).
    fun token_objects_total(s: &mut Scenario, addr: address): u64 {
        s.next_tx(addr);
        let ids = ts::ids_for_sender<Token<TEST_ASSET>>(s);
        let mut total = 0;
        ids.do!(|id| {
            let t = s.take_from_sender_by_id<Token<TEST_ASSET>>(id);
            total = total + t.value();
            s.return_to_sender(t);
        });
        total
    }

    // === Main flow: full lifecycle ===

    #[test]
    fun e2e_full_lifecycle() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, mut dl, policy) = setup(&mut s, &clock);

        // ① Reg S offering: blocked includes US, soft_cap, per-identity quota, two-tranche lockup
        s.next_tx(ADMIN);
        create_reg_s_offering(&registry, SOFT_CAP, false, two_tranche_lockup(), &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();

        // ② Multi-user subscription (identity dual-address PRO / PRO_ALT aggregated exactly
        //    to max boundary, INV-10; US jurisdiction rejected: see e2e_us_subscriber_blocked_by_reg_s)
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, RETAIL, 6_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, PRO, 4_000, &clock);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, PRO_ALT, 4_000, &clock);
        assert!(offering::identity_subscription_of(&off, b"id-pro") == MAX_PER_ID);
        assert!(offering::total_subscribed(&off) == 14_000);
        assert!(offering::escrow_value(&off) == 14_000);

        // ③ close (anyone may trigger): 140 lots > 100 lots over-subscribed → Settled
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(RETAIL);
        offering::close(&mut off, &dl, &clock, s.ctx());
        assert!(offering::status(&off) == offering::status_settled());

        // ④ claim: pro-rata manual verification — allocation ratio 100/140, floor division
        //    RETAIL 60 lots → floor(60×100/140) = 42 lots = 420 T, refund 1_800;
        //    PRO / PRO_ALT each 40 lots → 28 lots = 280 T, each refund 1_200
        let (alloc, refund) = offering::allocation_of(&off, RETAIL);
        assert!(alloc == 420 && refund == 1_800);
        s.next_tx(RETAIL);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, RETAIL) == 420);
        // §7.4 lock table: 420 → 210 (UNLOCK1) + 210 (UNLOCK2), fully locked
        assert!(cr::locked_amount(&registry, RETAIL, &clock) == 420);
        assert!(cr::transferable_balance(&registry, &ledger, RETAIL, &clock) == 0);
        assert_refund(&mut s, RETAIL, 1_800);
        // INV-9 mid-state: escrow = unclaimed subscription funds (PRO 4_000 + PRO_ALT 4_000) +
        //   settled proceeds not yet withdrawn 4_200
        assert!(offering::escrow_value(&off) == 12_200);
        assert!(offering::proceeds_accrued(&off) == 4_200);

        s.next_tx(PRO);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert_refund(&mut s, PRO, 1_200);
        s.next_tx(PRO_ALT);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        assert_refund(&mut s, PRO_ALT, 1_200);
        assert!(rl::balance_of(&ledger, PRO) == 280);
        assert!(rl::balance_of(&ledger, PRO_ALT) == 280);
        // Σ allocated 980 ≤ offered 1_000 (INV-9 no over-issuance); register = dividend denominator
        assert!(rl::total_supply(&ledger) == 980);
        assert!(offering::escrow_value(&off) == 9_800);
        assert!(offering::proceeds_accrued(&off) == 9_800);

        // ⑤ Issuer withdraws proceeds (fee 0 → net = gross, escrow cleared, INV-9 final state)
        s.next_tx(ADMIN);
        let proceeds = offering::withdraw_proceeds(&mut off, &registry, &dl, &clock, s.ctx());
        assert!(proceeds.burn_for_testing() == 9_800);
        assert!(offering::escrow_value(&off) == 0);

        // ⑥ Unlock and transfer: transfer rejected during lockup period — see
        //    e2e_transfer_during_lockup_rejected; after UNLOCK1 the first tranche unlocks
        //    per Clock at the moment of call, true token::transfer + rule approval flow succeeds
        clock.set_for_testing(UNLOCK1);
        assert!(cr::transferable_balance(&registry, &ledger, PRO, &clock) == 140);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, PRO, RETAIL, 100);
        assert!(rl::balance_of(&ledger, PRO) == 180);
        assert!(rl::balance_of(&ledger, RETAIL) == 520);
        // RETAIL: 520 − locked 210 (UNLOCK2 tranche) = 310 transferable
        assert!(cr::transferable_balance(&registry, &ledger, RETAIL, &clock) == 310);

        // ⑦ Distribute dividend 9_800 (total supply 980 → 10 per unit): locked balance
        //    accrues interest as normal (§7.4, PRO_ALT still has 140 locked, accrues on full 280)
        s.next_tx(ADMIN);
        // DIV-M1: Guardian (= ADMIN) whitelists USD before the Issuer may distribute it
        dividend::whitelist_dividend_token<TEST_ASSET, USD>(&registry, &mut ledger, s.ctx());
        dividend::distribute<TEST_ASSET, USD>(
            &registry,
            &mut ledger,
            &dl,
            coin::mint_for_testing<USD>(9_800, s.ctx()),
            &clock,
            s.ctx(),
        );
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, RETAIL) == 5_200);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, PRO) == 1_800);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, PRO_ALT) == 2_800);
        // INV-2: escrow = Σ payable (exact equality in the divisible case)
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 9_800);

        claim_dividend_and_assert(
            &mut s, &registry, &mut ledger, &kyc_reg, &dl, &clock, RETAIL, 5_200,
        );
        claim_dividend_and_assert(&mut s, &registry, &mut ledger, &kyc_reg, &dl, &clock, PRO, 1_800);
        // PRO_ALT does not claim — its 2_800 pending is left to migrate with force-reissue
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 2_800);

        // ⑧ Guardian force-reissue (ADR-009 lost-key recovery): PRO_ALT → NEW_ADDR,
        //    balance + pending + lockup tranches migrated
        // Dual-control: ADMIN holds both Guardian and Issuer here, so it proposes then approves.
        s.next_tx(ADMIN);
        cr::propose_reissue(&mut registry, PRO_ALT, NEW_ADDR, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, PRO_ALT, NEW_ADDR, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, PRO_ALT) == 0);
        assert!(rl::balance_of(&ledger, NEW_ADDR) == 280);
        // INV-11: retired amount = reissued amount, total_supply unchanged, retired counted in retired
        assert!(rl::retired(&ledger) == 280);
        assert!(rl::total_supply(&ledger) == 980);
        // Dividend pending follows the register (§8.2 linkage)
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, PRO_ALT) == 0);
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, NEW_ADDR) == 2_800);
        // Lockup tranches migrated: UNLOCK2 tranche 140 remains active at new address (lockup cannot be escaped via recovery)
        assert!(cr::locked_amount(&registry, PRO_ALT, &clock) == 0);
        assert!(cr::locked_amount(&registry, NEW_ADDR, &clock) == 140);
        assert!(cr::transferable_balance(&registry, &ledger, NEW_ADDR, &clock) == 140);
        // Old address becomes dead account: register 0, transferable 0 (rule-side rejection: see
        // e2e_dead_token_transfer_rejected_after_reissue)
        assert!(cr::transferable_balance(&registry, &ledger, PRO_ALT, &clock) == 0);

        // New address claims migrated dividend successfully
        claim_dividend_and_assert(
            &mut s, &registry, &mut ledger, &kyc_reg, &dl, &clock, NEW_ADDR, 2_800,
        );
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 0);

        // ⑨ INV-1 full-form reconciliation: total Token objects (including dead Token
        //    280 in PRO_ALT's wallet) = Σ active register balances (980) + cumulative
        //    retired not yet burned (280) = 1_260
        let dead = token_objects_total(&mut s, PRO_ALT);
        assert!(dead == 280);
        let object_total = token_objects_total(&mut s, RETAIL) +
            token_objects_total(&mut s, PRO) +
            token_objects_total(&mut s, NEW_ADDR) + dead;
        assert!(object_total == 1_260);
        assert!(object_total == rl::total_supply(&ledger) + rl::retired(&ledger));
        // INV-8: Phase 1 to_coin fully disabled, no Coin<TEST_ASSET> ever leaves over the full lifecycle
        assert!(!ts::has_most_recent_for_address<Coin<TEST_ASSET>>(RETAIL));
        assert!(!ts::has_most_recent_for_address<Coin<TEST_ASSET>>(PRO));
        assert!(!ts::has_most_recent_for_address<Coin<TEST_ASSET>>(PRO_ALT));
        assert!(!ts::has_most_recent_for_address<Coin<TEST_ASSET>>(NEW_ADDR));
        assert!(!ts::has_most_recent_for_address<Coin<TEST_ASSET>>(ADMIN));

        // ⑩ Global pause: after enabling, visible from the next epoch under "current epoch" semantics —
        //    this predicate is shared by the protocol-layer interception of Coin<T> transaction inputs
        //    and explicit checks in subscribe / close / claim / claim_refund / distribute /
        //    dividend claim (abort paths: see offering_tests / dividend_tests and the two pause
        //    test cases in this file)
        s.next_tx(ADMIN);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        assert!(coin::deny_list_v2_is_global_pause_enabled_next_epoch<TEST_ASSET>(&dl));
        s.next_epoch(ADMIN);
        assert!(
            coin::deny_list_v2_is_global_pause_enabled_current_epoch<TEST_ASSET>(&dl, s.ctx()),
        );

        // Lift pause: resumes from the next epoch
        s.next_tx(ADMIN);
        cr::disable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        assert!(
            !coin::deny_list_v2_is_global_pause_enabled_current_epoch<TEST_ASSET>(&dl, s.ctx()),
        );

        // ⑪ Post-resume verification: distribute another 1_960 (2 per unit) and all users
        //    claim in full, escrow returns to zero
        s.next_tx(ADMIN);
        dividend::distribute<TEST_ASSET, USD>(
            &registry,
            &mut ledger,
            &dl,
            coin::mint_for_testing<USD>(1_960, s.ctx()),
            &clock,
            s.ctx(),
        );
        claim_dividend_and_assert(
            &mut s, &registry, &mut ledger, &kyc_reg, &dl, &clock, RETAIL, 1_040,
        );
        claim_dividend_and_assert(&mut s, &registry, &mut ledger, &kyc_reg, &dl, &clock, PRO, 360);
        claim_dividend_and_assert(
            &mut s, &registry, &mut ledger, &kyc_reg, &dl, &clock, NEW_ADDR, 560,
        );
        assert!(rl::escrow_value<TEST_ASSET, USD>(&ledger) == 0);
        // Retired address receives nothing from start to finish
        assert!(dividend::claimable<TEST_ASSET, USD>(&ledger, PRO_ALT) == 0);

        ts::return_shared(off);
        teardown(registry, ledger, kyc_reg, dl, policy);
        clock.destroy_for_testing();
        s.end();
    }

    // === Companion abort test cases (rejection paths referenced in main flow comments) ===

    /// Reg S config (issuance-level blocked includes US): US jurisdiction subscriber rejected →
    /// kyc::EJurisdictionBlocked (INV-13/14, issuance-level requirement is independent of
    /// asset-level open Requirement).
    #[test, expected_failure(abort_code = 3005, location = lockstream::kyc)]
    fun e2e_us_subscriber_blocked_by_reg_s() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, dl, _policy) = setup(&mut s, &clock);
        s.next_tx(ADMIN);
        create_reg_s_offering(&registry, SOFT_CAP, false, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, US_USER, 2_000, &clock);
        abort 0
    }

    /// During lockup period (before UNLOCK1), true transfer flow rejected by rule (INV-5):
    /// after IPO claim with lockup applied, transferable balance is 0; transferring 1 unit
    /// triggers rules::EExceedsTransferable.
    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun e2e_transfer_during_lockup_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl, policy) = setup(&mut s, &clock);
        s.next_tx(ADMIN);
        create_reg_s_offering(&registry, SOFT_CAP, false, two_tranche_lockup(), &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, RETAIL, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(RETAIL);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        // Allocated 200 fully locked (two tranches 100 + 100), CLOSE_AT < UNLOCK1
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, RETAIL, PRO, 1);
        abort 0
    }

    /// INV-12 lazy dead Token: after force-reissue, old address KYC still valid and not frozen,
    /// holding original Token object through true transfer flow → register balance 0 →
    /// rules::EExceedsTransferable.
    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun e2e_dead_token_transfer_rejected_after_reissue() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl, policy) = setup(&mut s, &clock);
        s.next_tx(ADMIN);
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, 1_000, PRO_ALT, &clock, s.ctx());
        cr::propose_reissue(&mut registry, PRO_ALT, NEW_ADDR, &clock, s.ctx());
        cr::approve_reissue(&mut registry, &mut ledger, &kyc_reg, PRO_ALT, NEW_ADDR, &clock, s.ctx());
        // Old Token object (1_000) still in PRO_ALT's wallet, but register balance already cleared
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, PRO_ALT, PRO, 100);
        abort 0
    }

    /// INV-13 supplement: IPO claim deferred for frozen address (KYC check passes, then
    /// mint_internal rejects with compliance_registry::ERecipientFrozen).
    #[test, expected_failure(abort_code = 2008, location = lockstream::compliance_registry)]
    fun e2e_offering_claim_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, dl, _policy) = setup(&mut s, &clock);
        s.next_tx(ADMIN);
        create_reg_s_offering(&registry, SOFT_CAP, false, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, RETAIL, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(ADMIN);
        offering::close(&mut off, &dl, &clock, s.ctx());
        cr::freeze_address(&mut registry, RETAIL, &clock, s.ctx());
        s.next_tx(RETAIL);
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        abort 0
    }

    /// D7 pause coverage supplement: withdraw_subscription under global pause →
    /// offering::EGloballyPaused (subscribe / claim / distribute / dividend claim pause
    /// rejections already covered by offering_tests / dividend_tests).
    #[test, expected_failure(abort_code = 6010, location = lockstream::offering)]
    fun e2e_withdraw_subscription_blocked_when_paused() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, mut dl, _policy) = setup(&mut s, &clock);
        s.next_tx(ADMIN);
        create_reg_s_offering(&registry, SOFT_CAP, true, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, RETAIL, 2_000, &clock);
        s.next_tx(ADMIN);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        s.next_tx(RETAIL);
        let _c = offering::withdraw_subscription(&mut off, &registry, &kyc_reg, &dl, 1_000, &clock, s.ctx());
        abort 0
    }

    /// D7 pause coverage supplement: claim_refund under global pause → offering::EGloballyPaused.
    #[test, expected_failure(abort_code = 6010, location = lockstream::offering)]
    fun e2e_claim_refund_blocked_when_paused() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, mut dl, _policy) = setup(&mut s, &clock);
        s.next_tx(ADMIN);
        // soft_cap unreachable → close falls into Cancelled full-refund path
        create_reg_s_offering(&registry, 20_000, false, vector[], &clock, s.ctx());
        s.next_tx(ADMIN);
        let mut off = s.take_shared<Offering<TEST_ASSET, SUI>>();
        clock.set_for_testing(OPEN_AT);
        subscribe_as(&mut s, &mut off, &registry, &kyc_reg, &dl, RETAIL, 2_000, &clock);
        clock.set_for_testing(CLOSE_AT);
        s.next_tx(RETAIL);
        offering::close(&mut off, &dl, &clock, s.ctx());
        assert!(offering::status(&off) == offering::status_cancelled());
        s.next_tx(ADMIN);
        cr::enable_global_pause(&mut registry, &mut dl, &clock, s.ctx());
        s.next_epoch(ADMIN);
        s.next_tx(RETAIL);
        let _c = offering::claim_refund(&mut off, &registry, &dl, &clock, s.ctx());
        abort 0
    }
}
