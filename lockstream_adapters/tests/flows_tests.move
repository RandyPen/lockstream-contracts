/// Restricted-asset OTW (exclusive to flows tests).
#[test_only]
module lockstream_adapters::flow_asset {
    public struct FLOW_ASSET has drop {}
}

/// ADR-016 flows module unit tests (migration step 1: the module has no adapter
/// callers yet, so the public(package) entries are driven directly from this
/// same-package test module).
///
/// Fixture scope (same pattern as deepbook_adapter_tests): lockstream side fully
/// real — issuance::create_asset bootstraps a real asset + kyc attest +
/// Guardian authorize_adapter; rules checks are real. SUI plays the open
/// (never-registered) asset; FLOW_ASSET plays the regulated asset and is
/// explicitly recorded in the RegulatedAssetRegistry where a test needs the
/// registered state (Q1 = (c): no backstop registration inside flows).
///
/// Witnesses: FlowsTestAdapter is the authorized adapter witness (Guardian
/// registers it cross-package, same as the rules_tests TestAdapter pattern);
/// OtherAdapter is a second witness used to exercise the Q4 binding assertion
/// (8406) in consume_inflow.
#[test_only]
module lockstream_adapters::flows_tests {
    use std::type_name;
    use sui::clock::{Self, Clock};
    use sui::coin::{Self, Coin};
    use sui::deny_list::{Self, DenyList};
    use sui::event;
    use sui::sui::SUI;
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::{Token, TokenPolicy};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::regulated_registry::{Self, RegulatedAssetRegistry};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::rules;
    use lockstream_adapters::flow_asset::FLOW_ASSET;
    use lockstream_adapters::flows;

    /// Deployer = initial Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    /// KYC-verified user
    const ALICE: address = @0xA1;
    /// Second KYC-verified user (addr-mismatch scenarios)
    const BOB: address = @0xB2;
    /// Address with no KYC
    const NOKYC: address = @0x99;

    const HK: u16 = 344;
    const EXPIRES: u64 = 1_000_000_000;

    /// Adapter witness authorized by the Guardian in these tests (no public
    /// constructor outside this module).
    public struct FlowsTestAdapter has drop {}
    /// Second adapter witness, never the constructor of a regulated Inflow —
    /// used to hit the Q4 binding assertion (8406).
    public struct OtherAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): KycRegistry + RegulatedAssetRegistry singletons + create_asset;
    /// tx2 (@0x0): DenyList singleton; tx3 (ADMIN): register issuer + attest
    /// ALICE/BOB (Q8: adapter usage presumes a KYC entry for every test address
    /// that operates).
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (
        ComplianceRegistry<FLOW_ASSET>,
        RightsLedger<FLOW_ASSET>,
        KycRegistry,
        TokenPolicy<FLOW_ASSET>,
        RegulatedAssetRegistry,
    ) {
        kyc::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<FLOW_ASSET>(),
            6,
            b"FLW",
            b"Flows Test Asset",
            b"adr-016 flows module test asset",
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
        kyc::attest(&mut kyc_reg, BOB, b"id-bob", HK, 1, EXPIRES, clock, s.ctx());

        let registry = s.take_shared<ComplianceRegistry<FLOW_ASSET>>();
        let ledger = s.take_shared<RightsLedger<FLOW_ASSET>>();
        let policy = s.take_shared<TokenPolicy<FLOW_ASSET>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        (registry, ledger, kyc_reg, policy, regulated)
    }

    fun teardown(
        registry: ComplianceRegistry<FLOW_ASSET>,
        ledger: RightsLedger<FLOW_ASSET>,
        kyc_reg: KycRegistry,
        policy: TokenPolicy<FLOW_ASSET>,
        regulated: RegulatedAssetRegistry,
    ) {
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(policy);
        ts::return_shared(regulated);
    }

    /// Issuer mints Token to a KYC-verified user (credits the rights ledger).
    fun mint_to(
        s: &mut Scenario,
        registry: &mut ComplianceRegistry<FLOW_ASSET>,
        ledger: &mut RightsLedger<FLOW_ASSET>,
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

    /// Platform-admin registers the test witness in the global official-adapter set
    /// (default-on for all regulated assets; prerequisite for the to_coin gate inside
    /// inflow_from_token under the new §3 authorization model).
    fun authorize_adapter(
        s: &mut Scenario,
        regulated: &mut RegulatedAssetRegistry,
        clock: &Clock,
    ) {
        s.next_tx(ADMIN);
        regulated_registry::register_official_adapter<FlowsTestAdapter>(regulated, clock, s.ctx());
    }

    /// Record FLOW_ASSET in the RegulatedAssetRegistry (proof = its
    /// ComplianceRegistry; Q1 = (c): flows performs no backstop registration, so
    /// tests that need the registered state do it explicitly).
    fun register_flow_asset(
        s: &mut Scenario,
        regulated: &mut RegulatedAssetRegistry,
        registry: &ComplianceRegistry<FLOW_ASSET>,
    ) {
        s.next_tx(ADMIN);
        regulated_registry::register_regulated_asset<FLOW_ASSET>(regulated, registry, s.ctx());
    }

    // === prove_regulated_leg / prove_open_leg / assert_legs: positive path ===

    /// Eligible user constructs both leg proofs; proof_regulated reports the
    /// constructor used; assert_legs<A, B> passes when assets and sender match.
    #[test]
    fun prove_legs_and_assert_legs_pass() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        let proof_a = flows::prove_regulated_leg<FLOW_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        assert!(flows::proof_regulated(&proof_a));
        assert!(!flows::proof_regulated(&proof_b));
        // Mandatory coverage assertion: matching assets + same sender → passes.
        flows::assert_legs<FLOW_ASSET, SUI>(&proof_a, &proof_b, s.ctx());

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === prove_regulated_leg: rejection paths ===

    /// No KYC entry → kyc::assert_eligible aborts in the 3000 range (3002
    /// EEntryNotFound, fail-closed).
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun prove_regulated_leg_no_kyc_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);

        s.next_tx(NOKYC);
        let _proof =
            flows::prove_regulated_leg<FLOW_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Constructor is in the asset's freeze table → 8405 EProverFrozen
    /// (≡ old shells' SenderFrozen/CallerFrozen).
    #[test, expected_failure(abort_code = 8405, location = lockstream_adapters::flows)]
    fun prove_regulated_leg_frozen_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);

        s.next_tx(ADMIN);
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());

        s.next_tx(ALICE);
        let _proof =
            flows::prove_regulated_leg<FLOW_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    // === prove_open_leg: rejection path (H-A1 bypass route 2 closed) ===

    /// A registered regulated asset cannot obtain an open-leg proof → 8400
    /// ELegAssetRegulated (the old world's "call the _tc shell and show only one
    /// side" silently passed; this is the fix point).
    #[test, expected_failure(abort_code = 8400, location = lockstream_adapters::flows)]
    fun prove_open_leg_registered_asset_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _policy, mut regulated) = setup(&mut s, &clock);
        register_flow_asset(&mut s, &mut regulated, &registry);

        s.next_tx(ALICE);
        let _proof = flows::prove_open_leg<FLOW_ASSET>(&regulated, s.ctx());
        abort 0
    }

    // === inflow_from_coin: open-leg deposit ===

    /// Unregistered asset wraps: face value / regulated flag are readable; an
    /// open Inflow carries no adapter binding (Q4: None), so any same-package
    /// witness may consume it.
    #[test]
    fun inflow_from_coin_unregistered_wraps() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        let flow =
            flows::inflow_from_coin<SUI>(&regulated, coin::mint_for_testing<SUI>(500, s.ctx()));
        assert!(flows::inflow_value(&flow) == 500);
        assert!(!flows::inflow_regulated(&flow));
        let (balance, restricted) = flows::consume_inflow(OtherAdapter {}, flow);
        assert!(!restricted);
        assert!(balance.destroy_for_testing() == 500);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    /// A registered regulated asset may not enter as a bare Coin → 8401
    /// EInflowAssetRegulated (≡ the inbound side of old 8103).
    #[test, expected_failure(abort_code = 8401, location = lockstream_adapters::flows)]
    fun inflow_from_coin_registered_asset_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _policy, mut regulated) = setup(&mut s, &clock);
        register_flow_asset(&mut s, &mut regulated, &registry);

        s.next_tx(ALICE);
        let _flow = flows::inflow_from_coin<FLOW_ASSET>(
            &regulated,
            coin::mint_for_testing<FLOW_ASSET>(100, s.ctx()),
        );
        abort 0
    }

    // === inflow_from_token: regulated-leg deposit (full to_coin gate) ===

    /// Eligible Token deposit: gross ledger debit, envelope value/regulated flag
    /// correct, TokenUnwrapped event attributed to the constructing witness;
    /// consuming with the same witness yields the Balance (Q4 binding passes).
    #[test]
    fun inflow_from_token_full_gate_debits_ledger() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        s.next_tx(ALICE);
        let mut tok = s.take_from_sender<Token<FLOW_ASSET>>();
        let part = tok.split(400, s.ctx());
        let flow = flows::inflow_from_token(
            FlowsTestAdapter {},
            part,
            &policy,
            &registry,
            &regulated,
            &mut ledger,
            &kyc_reg,
            &clock,
            s.ctx(),
        );
        // Gross ledger debit at construction time (≡ old unwrap_token).
        assert!(flows::inflow_value(&flow) == 400);
        assert!(flows::inflow_regulated(&flow));
        assert!(rl::balance_of(&ledger, ALICE) == 600);
        assert!(rl::total_supply(&ledger) == 600);
        // TokenUnwrapped event with adapter attribution = the constructing witness.
        let events = event::events_by_type<rules::TokenUnwrapped<FLOW_ASSET>>();
        assert!(events == vector[rules::token_unwrapped_for_testing<FLOW_ASSET>(
            object::id(&ledger),
            ALICE,
            b"id-alice",
            type_name::with_defining_ids<FlowsTestAdapter>(),
            400,
            0,
        )]);

        // Same-witness consumption passes the Q4 binding assertion.
        let (balance, restricted) = flows::consume_inflow(FlowsTestAdapter {}, flow);
        assert!(restricted);
        assert!(balance.destroy_for_testing() == 400);

        tok.keep(s.ctx());
        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === consume_inflow: Q4 adapter binding ===

    /// A regulated Inflow constructed by witness A may not be consumed by
    /// witness B → 8406 EInflowAdapterMismatch (cross-adapter mixing closed).
    #[test, expected_failure(abort_code = 8406, location = lockstream_adapters::flows)]
    fun consume_inflow_witness_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<FLOW_ASSET>>();
        let flow = flows::inflow_from_token(
            FlowsTestAdapter {},
            tok,
            &policy,
            &registry,
            &regulated,
            &mut ledger,
            &kyc_reg,
            &clock,
            s.ctx(),
        );
        let (_balance, _restricted) = flows::consume_inflow(OtherAdapter {}, flow);
        abort 0
    }

    // === outflow_to_token: regulated-leg unload (full from_coin gate) ===

    /// Change re-credits the ledger and the Token lands on the sender (INV-16);
    /// TokenWrapped event emitted with the gross amount.
    #[test]
    fun outflow_to_token_recredits_ledger_and_keeps_token() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);

        s.next_tx(ALICE);
        let mut tok = s.take_from_sender<Token<FLOW_ASSET>>();
        let part = tok.split(400, s.ctx());
        let flow = flows::inflow_from_token(
            FlowsTestAdapter {},
            part,
            &policy,
            &registry,
            &regulated,
            &mut ledger,
            &kyc_reg,
            &clock,
            s.ctx(),
        );
        let (balance, _restricted) = flows::consume_inflow(FlowsTestAdapter {}, flow);
        assert!(rl::balance_of(&ledger, ALICE) == 600);

        // Unload via the from_coin gate: ledger re-credited to the full amount.
        let out = flows::new_outflow(balance);
        assert!(flows::outflow_value(&out) == 400);
        flows::outflow_to_token(
            out, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        assert!(rl::balance_of(&ledger, ALICE) == 1000);
        assert!(rl::total_supply(&ledger) == 1000);
        let events = event::events_by_type<rules::TokenWrapped<FLOW_ASSET>>();
        assert!(events == vector[rules::token_wrapped_for_testing<FLOW_ASSET>(
            object::id(&ledger),
            ALICE,
            b"id-alice",
            400,
            0,
        )]);
        tok.keep(s.ctx());

        // Re-wrapped Token lands on ALICE herself (INV-16): she now holds the
        // 600 remainder and the 400 re-wrap.
        s.next_tx(ALICE);
        let t1 = s.take_from_sender<Token<FLOW_ASSET>>();
        let t2 = s.take_from_sender<Token<FLOW_ASSET>>();
        assert!(t1.value() + t2.value() == 1000);
        assert!(t1.value() == 400 || t2.value() == 400);
        s.return_to_sender(t1);
        s.return_to_sender(t2);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    /// Zero-value Outflow is destroyed directly: no ledger write, no TokenWrapped
    /// event (union of the old rewrap_coin / restricted_to_token_keep guards).
    #[test]
    fun outflow_to_token_zero_destroyed_without_event() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, mut ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        flows::outflow_to_token(
            flows::new_outflow(sui::balance::zero<FLOW_ASSET>()),
            &policy,
            &registry,
            &mut ledger,
            &kyc_reg,
            &clock,
            s.ctx(),
        );
        assert!(event::events_by_type<rules::TokenWrapped<FLOW_ASSET>>().is_empty());
        assert!(rl::balance_of(&ledger, ALICE) == 0);

        // No Token object produced either.
        s.next_tx(ALICE);
        assert!(!s.has_most_recent_for_sender<Token<FLOW_ASSET>>());

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === outflow_to_coin: open-leg unload ===

    /// Unregistered asset passes: Coin lands on the sender (INV-16, no recipient
    /// parameter).
    #[test]
    fun outflow_to_coin_unregistered_lands_on_sender() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        let balance = coin::mint_for_testing<SUI>(250, s.ctx()).into_balance();
        flows::outflow_to_coin<SUI>(flows::new_outflow(balance), &regulated, s.ctx());

        s.next_tx(ALICE);
        let coin_back = s.take_from_sender<Coin<SUI>>();
        assert!(coin_back.value() == 250);
        s.return_to_sender(coin_back);

        // INV-16: lands on no other address.
        s.next_tx(ADMIN);
        assert!(!s.has_most_recent_for_sender<Coin<SUI>>());

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    /// A registered regulated asset may not exit as a bare Coin → 8402
    /// EOutflowAssetRegulated (≡ old 8204/8304).
    #[test, expected_failure(abort_code = 8402, location = lockstream_adapters::flows)]
    fun outflow_to_coin_registered_asset_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, _kyc_reg, _policy, mut regulated) = setup(&mut s, &clock);
        register_flow_asset(&mut s, &mut regulated, &registry);

        s.next_tx(ALICE);
        let balance = coin::mint_for_testing<FLOW_ASSET>(100, s.ctx()).into_balance();
        flows::outflow_to_coin<FLOW_ASSET>(flows::new_outflow(balance), &regulated, s.ctx());
        abort 0
    }

    /// Zero-value open Outflow is destroyed: no Coin object lands anywhere.
    #[test]
    fun outflow_to_coin_zero_destroyed() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        flows::outflow_to_coin<SUI>(
            flows::new_outflow(sui::balance::zero<SUI>()),
            &regulated,
            s.ctx(),
        );

        s.next_tx(ALICE);
        assert!(!s.has_most_recent_for_sender<Coin<SUI>>());

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === assert_legs: rejection paths (the H-A1 fix body) ===

    /// Proofs swapped against the generic type arguments → 8403 ELegAssetMismatch
    /// (per-leg matching is against the type arguments, not the caller's claim).
    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun assert_legs_asset_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        let proof_a = flows::prove_regulated_leg<FLOW_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        // Legs swapped: leg A expects FLOW_ASSET but gets the SUI proof.
        flows::assert_legs<FLOW_ASSET, SUI>(&proof_b, &proof_a, s.ctx());
        abort 0
    }

    /// The same proof fed to both legs of a two-asset operation → 8403 on the
    /// second leg (sketch §C scenario 3, bypass attempt C).
    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun assert_legs_same_proof_both_legs_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        let proof = flows::prove_regulated_leg<FLOW_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        // One FLOW_ASSET proof shown for both legs: leg B expects SUI → 8403.
        flows::assert_legs<FLOW_ASSET, SUI>(&proof, &proof, s.ctx());
        abort 0
    }

    /// Proofs constructed by ALICE presented in a tx sent by BOB → 8404
    /// ELegAddrMismatch (proofs are not transferable; same-tx construction is
    /// already guaranteed by drop-only, the addr check pins the sender).
    #[test, expected_failure(abort_code = 8404, location = lockstream_adapters::flows)]
    fun assert_legs_addr_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        let proof_a = flows::prove_regulated_leg<FLOW_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<SUI>(&regulated, s.ctx());

        // Sender switches to BOB: assets match, addr does not.
        s.next_tx(BOB);
        flows::assert_legs<FLOW_ASSET, SUI>(&proof_a, &proof_b, s.ctx());
        abort 0
    }
}
