/// §3 policy rules unit tests (test_scenario full real path: issuance::create_asset
/// creates a real asset, token::transfer / to_coin / from_coin produce real ActionRequests,
/// rule verify followed by confirm_request walks the complete approval flow).
///
/// Coverage:
/// - transfer happy path (ledger double-entry atomic update + TokenTransferred event + object-layer credit);
/// - failure branches on both sides: no KYC entry (3002) / revoked (3003) / jurisdiction blocked (3005) /
///   insufficient class (3007) — typed error codes in the 3000 range via kyc::assert_eligible;
///   frozen (5000/5001, rules-owned codes);
/// - lockup table boundary (§7.4): exactly equal to transferable balance passes, +1 rejected (5004),
///   full balance released at unlock_at timestamp (unlock evaluated live against Clock);
/// - forged request fail-closed (INV-14): amount exceeds ledger balance (5004, also covers INV-12 dead Token
///   lazy-invalidation semantics), missing recipient (5006);
/// - to_coin: unauthorized adapter rejected immediately (5005, default-closed: neither an official adapter nor allowed for this asset),
///   after registering an official adapter ledger debited + TokenUnwrapped event, lockup check (prevents locked balance escaping via DeFi), freeze rejected;
/// - from_coin positive and negative cases: re-entry via rights gate credits ledger + TokenWrapped event;
///   non-KYC Coin holder can never enter rights form (3002); freeze rejected (5000);
/// - ADR-013 integration: immediate dividend distribution after transfer — pending amounts not cross-contaminated
///   (real dividend::distribute / claim path).
#[test_only]
module lockstream::rules_tests {
    use std::type_name;
    use sui::clock::{Self, Clock};
    use sui::coin::{Self, Coin};
    use sui::deny_list::{Self, DenyList};
    use sui::event;
    use sui::sui::SUI;
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::{Self, Token, TokenPolicy};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::dividend;
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::regulated_registry::{Self as rr, RegulatedAssetRegistry};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::rules;
    use lockstream::test_asset::TEST_ASSET;

    /// Deployer = initial Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    const ALICE: address = @0xA1;
    const BOB: address = @0xB0;
    /// Address without KYC
    const CAROL: address = @0xCA;
    /// US-jurisdiction holder (used in blocked_jurisdictions branch)
    const US_INVESTOR: address = @0x05;
    /// Retail-class holder (used in min_investor_class branch)
    const RETAIL: address = @0x1E;

    const HK: u16 = 344;
    const US: u16 = 840;
    const EXPIRES: u64 = 1_000_000_000;

    /// Adapter witness (used to test the to_coin authorization allowlist)
    public struct TestAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): KycRegistry singleton + create_asset (open Requirement);
    /// tx2 (ADMIN): register issuer (ADMIN = platform_admin = issuer admin = operator), attest
    /// ALICE/BOB (HK, professional class 1), US_INVESTOR (US, 1), RETAIL (HK, retail class 0);
    /// CAROL skips KYC. Subsequent revocation/unbinding uses address-based API (sender = ADMIN).
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (
        ComplianceRegistry<TEST_ASSET>,
        RegulatedAssetRegistry,
        RightsLedger<TEST_ASSET>,
        KycRegistry,
        TokenPolicy<TEST_ASSET>,
    ) {
        kyc::init_for_testing(s.ctx());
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

        // DenyList singleton must be created by the system address (used for mint pause-bit check / dividend)
        s.next_tx(@0x0);
        deny_list::create_for_testing(s.ctx());

        s.next_tx(ADMIN);
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 1, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, BOB, b"id-bob", HK, 1, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, US_INVESTOR, b"id-us", US, 1, EXPIRES, clock, s.ctx());
        kyc::attest(&mut kyc_reg, RETAIL, b"id-retail", HK, 0, EXPIRES, clock, s.ctx());

        let registry = s.take_shared<ComplianceRegistry<TEST_ASSET>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let ledger = s.take_shared<RightsLedger<TEST_ASSET>>();
        let policy = s.take_shared<TokenPolicy<TEST_ASSET>>();
        (registry, regulated, ledger, kyc_reg, policy)
    }

    fun teardown(
        registry: ComplianceRegistry<TEST_ASSET>,
        regulated: RegulatedAssetRegistry,
        ledger: RightsLedger<TEST_ASSET>,
        kyc_reg: KycRegistry,
        policy: TokenPolicy<TEST_ASSET>,
    ) {
        ts::return_shared(registry);
        ts::return_shared(regulated);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(policy);
    }

    /// Issuer mint (recipient must be KYC-attested, not frozen, and global mint not paused;
    /// cr::mint self-validates; DenyList is created in setup and borrowed here temporarily).
    fun mint_to(
        s: &mut Scenario,
        registry: &mut ComplianceRegistry<TEST_ASSET>,
        ledger: &mut RightsLedger<TEST_ASSET>,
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

    /// Full real transfer: sender signs → split → token::transfer produces ActionRequest →
    /// rules::verify_transfer → token::confirm_request → keep the change.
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

    /// Full real to_coin (current tx must be sender): split → token::to_coin →
    /// rules::verify_to_coin (TestAdapter witness) → confirm. Returns the Coin and the change token.
    fun do_to_coin(
        s: &mut Scenario,
        policy: &TokenPolicy<TEST_ASSET>,
        registry: &ComplianceRegistry<TEST_ASSET>,
        regulated: &RegulatedAssetRegistry,
        ledger: &mut RightsLedger<TEST_ASSET>,
        kyc_reg: &KycRegistry,
        clock: &Clock,
        amount: u64,
    ): (Coin<TEST_ASSET>, Token<TEST_ASSET>) {
        let mut token = s.take_from_sender<Token<TEST_ASSET>>();
        let part = token.split(amount, s.ctx());
        let (coin, mut request) = token::to_coin(part, s.ctx());
        rules::verify_to_coin(
            TestAdapter {},
            policy,
            registry,
            regulated,
            ledger,
            kyc_reg,
            &mut request,
            clock,
            s.ctx(),
        );
        let (_action, _amount, _sender, _recipient) =
            token::confirm_request(policy, request, s.ctx());
        (coin, token)
    }

    /// KycAdmin overwrites the asset-level Requirement.
    fun set_requirement(
        s: &mut Scenario,
        registry: &mut ComplianceRegistry<TEST_ASSET>,
        blocked: vector<u16>,
        allowed: vector<u16>,
        min_class: u8,
    ) {
        s.next_tx(ADMIN);
        cr::set_requirement(registry, kyc::new_requirement(blocked, allowed, min_class), s.ctx());
    }

    /// Guardian freeze.
    fun freeze_addr(
        s: &mut Scenario,
        registry: &mut ComplianceRegistry<TEST_ASSET>,
        addr: address,
        clock: &Clock,
    ) {
        s.next_tx(ADMIN);
        cr::freeze_address(registry, addr, clock, s.ctx());
    }

    /// Issuer revocation (§5.4).
    fun revoke_kyc(s: &mut Scenario, kyc_reg: &mut KycRegistry, addr: address, clock: &Clock) {
        s.next_tx(ADMIN);
        kyc::revoke(kyc_reg, addr, clock, s.ctx());
    }

    /// Revoke + unbind = entry fully removed (constructs the "no KYC entry" branch).
    fun remove_kyc(s: &mut Scenario, kyc_reg: &mut KycRegistry, addr: address, clock: &Clock) {
        s.next_tx(ADMIN);
        kyc::revoke(kyc_reg, addr, clock, s.ctx());
        kyc::unbind(kyc_reg, addr, clock, s.ctx());
    }

    /// Platform admin (= ADMIN, the init sender) adds TestAdapter to the global official set,
    /// making it default-on for every restricted asset (no per-asset override needed).
    fun authorize_test_adapter(
        s: &mut Scenario,
        regulated: &mut RegulatedAssetRegistry,
        clock: &Clock,
    ) {
        s.next_tx(ADMIN);
        rr::register_official_adapter<TestAdapter>(regulated, clock, s.ctx());
    }

    // === transfer happy path (ADR-008: approve and ledger update complete atomically) ===

    /// Ledger double-entry atomic update, total_supply unchanged, TokenTransferred event fields
    /// (§8.4 reporting source: both-side identity_id + gross amount + timestamp), BOB credited at object layer.
    #[test]
    fun transfer_moves_ledger_and_emits_event() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 400);

        // Ledger: sender debit / recipient credit completed atomically (ADR-008)
        assert!(rl::balance_of(&ledger, ALICE) == 600);
        assert!(rl::balance_of(&ledger, BOB) == 400);
        assert!(rl::total_supply(&ledger) == 1000);
        // Event (identity_id / gross amount / timestamp, §8.4)
        let events = event::events_by_type<rules::TokenTransferred<TEST_ASSET>>();
        assert!(events == vector[rules::token_transferred_for_testing<TEST_ASSET>(
            object::id(&ledger),
            ALICE,
            b"id-alice",
            BOB,
            b"id-bob",
            400,
            0,
        )]);
        // Object layer: BOB received 400 Token
        s.next_tx(BOB);
        let received = s.take_from_sender<Token<TEST_ASSET>>();
        assert!(received.value() == 400);
        s.return_to_sender(received);

        teardown(registry, regulated, ledger, kyc_reg, policy);
        clock.destroy_for_testing();
        s.end();
    }

    // === transfer: sender-side failure branches (§5.3 decision chain + §5.5 freeze) ===

    /// sender has no KYC entry (fully removed after revoke + unbind) → kyc 3002.
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun transfer_sender_without_entry_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, mut kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        remove_kyc(&mut s, &mut kyc_reg, ALICE, &clock);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 100);
        abort 0
    }

    /// sender is revoked → kyc 3003.
    #[test, expected_failure(abort_code = 3003, location = lockstream::kyc)]
    fun transfer_sender_revoked_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, mut kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        revoke_kyc(&mut s, &mut kyc_reg, ALICE, &clock);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 100);
        abort 0
    }

    /// sender jurisdiction matches blocked list (effective immediately after KycAdmin tightens Requirement) → kyc 3005.
    #[test, expected_failure(abort_code = 3005, location = lockstream::kyc)]
    fun transfer_sender_jurisdiction_blocked_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        set_requirement(&mut s, &mut registry, vector[HK], vector[], 0);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 100);
        abort 0
    }

    /// sender investor class too low (ALICE is class 1, threshold raised to 2) → kyc 3007.
    #[test, expected_failure(abort_code = 3007, location = lockstream::kyc)]
    fun transfer_sender_class_too_low_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        set_requirement(&mut s, &mut registry, vector[], vector[], 2);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 100);
        abort 0
    }

    /// sender is in the freeze list → rules 5000.
    #[test, expected_failure(abort_code = 5000, location = lockstream::rules)]
    fun transfer_sender_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        freeze_addr(&mut s, &mut registry, ALICE, &clock);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 100);
        abort 0
    }

    // === transfer: recipient-side failure branches (ADR-011 both-side validation) ===

    /// recipient has no KYC entry → kyc 3002.
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun transfer_recipient_without_entry_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, CAROL, 100);
        abort 0
    }

    /// recipient is revoked → kyc 3003.
    #[test, expected_failure(abort_code = 3003, location = lockstream::kyc)]
    fun transfer_recipient_revoked_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, mut kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        revoke_kyc(&mut s, &mut kyc_reg, BOB, &clock);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 100);
        abort 0
    }

    /// recipient jurisdiction matches blocked list (Reg S semantics: block US) → kyc 3005.
    #[test, expected_failure(abort_code = 3005, location = lockstream::kyc)]
    fun transfer_recipient_jurisdiction_blocked_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        set_requirement(&mut s, &mut registry, vector[US], vector[], 0);
        do_transfer(
            &mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, US_INVESTOR, 100,
        );
        abort 0
    }

    /// recipient investor class too low (RETAIL is class 0, threshold is 1; sender ALICE is class 1 and passes)
    /// → kyc 3007.
    #[test, expected_failure(abort_code = 3007, location = lockstream::kyc)]
    fun transfer_recipient_class_too_low_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        set_requirement(&mut s, &mut registry, vector[], vector[], 1);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, RETAIL, 100);
        abort 0
    }

    /// recipient is in the freeze list → rules 5001.
    #[test, expected_failure(abort_code = 5001, location = lockstream::rules)]
    fun transfer_recipient_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        freeze_addr(&mut s, &mut registry, BOB, &clock);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 100);
        abort 0
    }

    // === transfer: lockup table boundary (§7.4 transferable balance = ledger balance − locked amount) ===

    /// Lock 600 / hold 1000: amount exactly equals transferable balance of 400, passes.
    #[test]
    fun transfer_exact_transferable_at_lock_boundary() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(2000, 600)]);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 400);

        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 400);

        assert!(rl::balance_of(&ledger, ALICE) == 600);
        assert!(rl::balance_of(&ledger, BOB) == 400);
        // After transfer, ledger balance 600 = locked amount 600, transferable balance becomes zero (INV-5)
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 0);

        teardown(registry, regulated, ledger, kyc_reg, policy);
        clock.destroy_for_testing();
        s.end();
    }

    /// One moment before unlock (unlock_at − 1), exceeds transferable balance by 1 unit → rules 5004.
    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun transfer_locked_plus_one_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(2000, 600)]);
        clock.set_for_testing(1999);
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 401);
        abort 0
    }

    /// At unlock time (now == unlock_at), lockup is automatically released as computed live from Clock, no transaction needed: full balance passes.
    #[test]
    fun transfer_full_balance_at_unlock_time() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(2000, 600)]);
        clock.set_for_testing(2000);
        assert!(cr::transferable_balance(&registry, &ledger, ALICE, &clock) == 1000);

        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 1000);

        assert!(rl::balance_of(&ledger, ALICE) == 0);
        assert!(rl::balance_of(&ledger, BOB) == 1000);

        teardown(registry, regulated, ledger, kyc_reg, policy);
        clock.destroy_for_testing();
        s.end();
    }

    // === transfer: forged request fail-closed (INV-14 / INV-12) ===

    /// token::new_request forges a request with amount exceeding ledger balance → rules 5004
    /// (ledger balance sufficiency check also covers INV-12 dead Token laziness: after invalidation
    /// balance is 0, no amount can pass).
    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun transfer_request_exceeding_ledger_balance_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        s.next_tx(ALICE);
        let mut request = token::new_request<TEST_ASSET>(
            token::transfer_action(),
            1001,
            option::some(BOB),
            option::none(),
            s.ctx(),
        );
        rules::verify_transfer(
            &policy, &registry, &mut ledger, &kyc_reg, &mut request, &clock, s.ctx(),
        );
        abort 0
    }

    /// transfer request missing recipient → rules 5006 (fail-closed, does not default to pass).
    #[test, expected_failure(abort_code = 5006, location = lockstream::rules)]
    fun transfer_request_without_recipient_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        s.next_tx(ALICE);
        let mut request = token::new_request<TEST_ASSET>(
            token::transfer_action(),
            100,
            option::none(),
            option::none(),
            s.ctx(),
        );
        rules::verify_transfer(
            &policy, &registry, &mut ledger, &kyc_reg, &mut request, &clock, s.ctx(),
        );
        abort 0
    }

    // === to_coin (§3 rights gate exit: authorized adapters only) ===

    /// New model: TestAdapter is neither an official adapter nor explicitly allowed for this asset,
    /// so the gate is closed by default and the witness is rejected immediately → rules 5005.
    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun to_coin_unauthorized_adapter_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        s.next_tx(ALICE);
        let (_coin, _token) =
            do_to_coin(&mut s, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, 400);
        abort 0
    }

    /// After authorization, passes: ledger debited (total_supply = rights-form total decremented in sync) +
    /// TokenUnwrapped event (including adapter witness type).
    #[test]
    fun to_coin_authorized_debits_ledger_and_emits_event() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        authorize_test_adapter(&mut s, &mut regulated, &clock);

        s.next_tx(ALICE);
        let (coin, token) =
            do_to_coin(&mut s, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, 400);
        assert!(coin.value() == 400);
        assert!(rl::balance_of(&ledger, ALICE) == 600);
        assert!(rl::total_supply(&ledger) == 600);
        let events = event::events_by_type<rules::TokenUnwrapped<TEST_ASSET>>();
        assert!(events == vector[rules::token_unwrapped_for_testing<TEST_ASSET>(
            object::id(&ledger),
            ALICE,
            b"id-alice",
            type_name::with_defining_ids<TestAdapter>(),
            400,
            0,
        )]);

        coin.burn_for_testing();
        token.keep(s.ctx());
        teardown(registry, regulated, ledger, kyc_reg, policy);
        clock.destroy_for_testing();
        s.end();
    }

    /// to_coin is also subject to lockup table constraints (prevents locked balance escaping via DeFi adapter, INV-5) → rules 5004.
    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun to_coin_locked_amount_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        authorize_test_adapter(&mut s, &mut regulated, &clock);
        cr::add_lockups(&mut registry, ALICE, vector[cr::new_lockup_tranche(2000, 600)]);

        s.next_tx(ALICE);
        let (_coin, _token) =
            do_to_coin(&mut s, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, 401);
        abort 0
    }

    /// sender is in the freeze list → rules 5000 (freeze is comprehensive, INV-13).
    #[test, expected_failure(abort_code = 5000, location = lockstream::rules)]
    fun to_coin_frozen_sender_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        authorize_test_adapter(&mut s, &mut regulated, &clock);
        freeze_addr(&mut s, &mut registry, ALICE, &clock);

        s.next_tx(ALICE);
        let (_coin, _token) =
            do_to_coin(&mut s, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, 400);
        abort 0
    }

    // === from_coin (§3 rights gate entry: sole path from Coin → Token) ===

    /// Happy path: to_coin out → from_coin back, ledger returns to original balance, TokenWrapped event.
    #[test]
    fun from_coin_credits_ledger_and_emits_event() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        authorize_test_adapter(&mut s, &mut regulated, &clock);

        s.next_tx(ALICE);
        let (coin, token) =
            do_to_coin(&mut s, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, 400);
        assert!(rl::balance_of(&ledger, ALICE) == 600);

        let (token_back, mut request) = token::from_coin(coin, s.ctx());
        rules::verify_from_coin(
            &policy, &registry, &mut ledger, &kyc_reg, &mut request, &clock, s.ctx(),
        );
        let (_action, _amount, _sender, _recipient) =
            token::confirm_request(&policy, request, s.ctx());

        assert!(token_back.value() == 400);
        assert!(rl::balance_of(&ledger, ALICE) == 1000);
        assert!(rl::total_supply(&ledger) == 1000);
        let events = event::events_by_type<rules::TokenWrapped<TEST_ASSET>>();
        assert!(events == vector[rules::token_wrapped_for_testing<TEST_ASSET>(
            object::id(&ledger),
            ALICE,
            b"id-alice",
            400,
            0,
        )]);

        token.keep(s.ctx());
        token_back.keep(s.ctx());
        teardown(registry, regulated, ledger, kyc_reg, policy);
        clock.destroy_for_testing();
        s.end();
    }

    /// Negative case: non-KYC address (CAROL) holds Coin via free transfer, from_coin rejected →
    /// kyc 3002 (rights gate: can never enter rights form, §3).
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun from_coin_non_kyc_holder_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        authorize_test_adapter(&mut s, &mut regulated, &clock);

        s.next_tx(ALICE);
        let (coin, token) =
            do_to_coin(&mut s, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, 400);
        // Coin form is freely transferable (no rights), flows into non-KYC address
        transfer::public_transfer(coin, CAROL);
        token.keep(s.ctx());

        s.next_tx(CAROL);
        let coin = s.take_from_sender<Coin<TEST_ASSET>>();
        let (_token_back, mut request) = token::from_coin(coin, s.ctx());
        rules::verify_from_coin(
            &policy, &registry, &mut ledger, &kyc_reg, &mut request, &clock, s.ctx(),
        );
        abort 0
    }

    /// Negative case: sender is in the freeze list → rules 5000.
    #[test, expected_failure(abort_code = 5000, location = lockstream::rules)]
    fun from_coin_frozen_sender_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        authorize_test_adapter(&mut s, &mut regulated, &clock);

        s.next_tx(ALICE);
        let (coin, token) =
            do_to_coin(&mut s, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, 400);
        transfer::public_transfer(coin, ALICE);
        token.keep(s.ctx());

        freeze_addr(&mut s, &mut registry, ALICE, &clock);

        s.next_tx(ALICE);
        let coin = s.take_from_sender<Coin<TEST_ASSET>>();
        let (_token_back, mut request) = token::from_coin(coin, s.ctx());
        rules::verify_from_coin(
            &policy, &registry, &mut ledger, &kyc_reg, &mut request, &clock, s.ctx(),
        );
        abort 0
    }

    // === ADR-013 integration: immediate dividend distribution after transfer, pending amounts not cross-contaminated ===

    /// Full real dividend path: distribute 100 (ALICE holds all 1000 shares) → transfer 400 to BOB
    /// (piggyback settlement: ALICE pending 100 preserved, BOB checkpoint advanced to current index) →
    /// distribute another 100 → ALICE entitled to 100 + 600×0.1 = 160, BOB only 400×0.1 = 40,
    /// first-round dividend not leaked to BOB at all; after ALICE claims, escrow balance equals exactly BOB's unclaimed amount.
    #[test]
    fun transfer_then_distribute_pending_isolated() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, regulated, mut ledger, kyc_reg, policy) = setup(&mut s, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        // First-round distribution: ledger at record date = ALICE 1000 (ADR-013 declare-and-execute)
        s.next_tx(ADMIN);
        let dl = s.take_shared<DenyList>();
        // DIV-M1: Guardian (= ADMIN) whitelists SUI before the Issuer may distribute it
        dividend::whitelist_dividend_token<TEST_ASSET, SUI>(&registry, &mut ledger, s.ctx());
        dividend::distribute<TEST_ASSET, SUI>(
            &registry,
            &mut ledger,
            &dl,
            coin::mint_for_testing<SUI>(100, s.ctx()),
            &clock,
            s.ctx(),
        );
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, ALICE) == 100);
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, BOB) == 0);

        // Transfer immediately after distribution: ledger write inside rule piggyback-settles (INV-4),
        // first-round pending is fixed under ALICE and does not move with the balance
        do_transfer(&mut s, &policy, &registry, &mut ledger, &kyc_reg, &clock, ALICE, BOB, 400);
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, ALICE) == 100);
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, BOB) == 0);

        // Second-round distribution: allocated pro-rata based on post-transfer balances 600 / 400
        s.next_tx(ADMIN);
        dividend::distribute<TEST_ASSET, SUI>(
            &registry,
            &mut ledger,
            &dl,
            coin::mint_for_testing<SUI>(100, s.ctx()),
            &clock,
            s.ctx(),
        );
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, ALICE) == 160);
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, BOB) == 40);
        assert!(rl::escrow_value<TEST_ASSET, SUI>(&ledger) == 200);

        // ALICE claims 160; BOB's 40 remains untouched in escrow (INV-2)
        s.next_tx(ALICE);
        dividend::claim<TEST_ASSET, SUI>(
            &registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx(),
        );
        s.next_tx(ALICE);
        let payout = s.take_from_sender<Coin<SUI>>();
        assert!(payout.value() == 160);
        payout.burn_for_testing();
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, ALICE) == 0);
        assert!(rl::claimable_of<TEST_ASSET, SUI>(&ledger, BOB) == 40);
        assert!(rl::escrow_value<TEST_ASSET, SUI>(&ledger) == 40);

        ts::return_shared(dl);
        teardown(registry, regulated, ledger, kyc_reg, policy);
        clock.destroy_for_testing();
        s.end();
    }
}
