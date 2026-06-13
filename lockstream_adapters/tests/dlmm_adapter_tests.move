/// Restricted-asset OTW (exclusive to DLMM adapter tests; module name uppercased to match + drop-only = valid OTW).
#[test_only]
module lockstream_adapters::dlmm_asset_x {
    public struct DLMM_ASSET_X has drop {}
}

/// Second restricted-asset OTW (used for the dual-regulated H-A1 regression).
#[test_only]
module lockstream_adapters::dlmm_asset_y {
    public struct DLMM_ASSET_Y has drop {}
}

/// §9.2 DLMM adapter interception-layer tests (ADR-016 unified interface;
/// test scope per ADR-015 / dlmm_adapter module header).
///
/// ⚠️ Reality boundary: cetus-dlmm-interface is a pure interface package — all protocol
/// function bodies `abort 1` and provide no test_only fixtures; Pool / GlobalConfig /
/// Versioned / Position cannot be constructed locally. Therefore:
///
/// - **Testable (within this file)**: paths that must be intercepted before any DLMM
///   call. After ADR-016 these are mostly **production functions directly testable
///   without a Pool**: the per-leg eligibility proofs (flows::prove_regulated_leg —
///   no KYC / revoked / expired → kyc 3000 range; frozen → flows 8405;
///   flows::prove_open_leg — registered asset → 8400), the leg-coverage assertion
///   (flows::assert_legs → 8403/8404), the deposit envelope under the DlmmAdapter
///   witness (dlmm_adapter::inflow_from_token: unauthorized witness → rules 5005;
///   locked → rules 5004; Q4 cross-adapter consumption → flows 8406), and the
///   withdrawal unloaders (flows::outflow_to_token / outflow_to_coin → 8402).
///   Also includes positive-path reconciliation: inflow/consume/outflow round trip
///   under the real DlmmAdapter witness — ledger debit/credit and Token settlement
///   (the locally reachable portion of INV-7 unit verification). Two seams stay
///   Pool-blocked and go through #[test_only] exits in dlmm_adapter:
///   consume_inflow_for_testing (Inflow disposal, witness-bound) and
///   assert_min_amount_out_for_testing (the ADP-H2 / remove-liquidity floor).
///
/// - **Not locally testable**: all paths through the 7 unified operation functions
///   (they take &mut Pool and other non-constructible protocol objects) — including
///   the module-level checks that fire after protocol objects are in place: pool
///   mismatch (8301) and insufficient deposit (8302), plus all positive paths (actual
///   effects and reconciliation for open-position / add-remove-liquidity / fee-collect /
///   reward-collect / swap). All of the above are deferred to testnet integration
///   verification (docs/testnet-plan.md).
///
/// INV-7 return-value audit (signature level, for auditors): all 8 public functions
/// in dlmm_adapter return (), ID, Inflow or Outflow envelopes; no Coin/Token appears
/// in any return signature; #[test_only] exits are absent from production bytecode.
#[test_only]
module lockstream_adapters::dlmm_adapter_tests {
    use sui::balance;
    use sui::clock::{Self, Clock};
    use sui::coin::{Self, Coin};
    use sui::deny_list::{Self, DenyList};
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::{Token, TokenPolicy};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::offering::{Self, Offering};
    use lockstream::regulated_registry::{Self, RegulatedAssetRegistry};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream_adapters::dlmm_adapter::{Self as adapter, DlmmAdapter};
    use lockstream_adapters::dlmm_asset_x::DLMM_ASSET_X;
    use lockstream_adapters::dlmm_asset_y::DLMM_ASSET_Y;
    use lockstream_adapters::flows;

    /// Deployer = initial Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    /// KYC-approved user
    const ALICE: address = @0xA1;
    /// Address with no KYC
    const BOB: address = @0xB0;

    const HK: u16 = 344;
    const EXPIRES: u64 = 1_000_000_000;
    const MINT: u64 = 1_000_000;

    /// Open-side unrestricted asset (subscription currency for offering / open-leg samples)
    public struct OPEN_USD has drop {}

    /// A second adapter witness, never used by dlmm_adapter — drives the Q4
    /// cross-adapter binding rejection (8406) against a DlmmAdapter-bound Inflow.
    public struct RogueAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    // === Fixtures (no DLMM protocol objects: interface package is non-constructible, see module header) ===

    /// tx1 (ADMIN): KycRegistry + RegulatedAssetRegistry + asset X; tx2 (@0x0):
    /// DenyList; tx3 (ADMIN): issuer registration + add ADMIN as operator +
    /// attest ALICE + record X in the RegulatedAssetRegistry (registration
    /// precedes authorize_adapter, ADR-016 §7.3) + (optional) Guardian
    /// authorization of the DlmmAdapter witness. ADMIN is platform_admin +
    /// issuer admin + operator (used by revocation tests).
    fun setup(s: &mut Scenario, clock: &Clock, authorize: bool) {
        kyc::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<DLMM_ASSET_X>(),
            6,
            b"DAX",
            b"Dlmm Asset X",
            b"dlmm adapter test asset x",
            b"https://example.com/x.svg",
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
        let mut registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let mut regulated = s.take_shared<RegulatedAssetRegistry>();
        // Without this entry every flows gate would fail open for X (H-1 residue);
        // registration precedes authorize_adapter (ADR-016 §7.3).
        regulated_registry::register_regulated_asset<DLMM_ASSET_X>(
            &mut regulated,
            &registry,
            s.ctx(),
        );
        if (authorize) {
            regulated_registry::register_official_adapter<DlmmAdapter>(&mut regulated, clock, s.ctx());
        };
        ts::return_shared(registry);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
    }

    /// Dual-regulated fixture for the H-A1 regression: assets X + Y, both
    /// recorded in the RegulatedAssetRegistry (no pool — the proofs under test
    /// are pure flows constructors and need no protocol object).
    fun setup_xy(s: &mut Scenario, clock: &Clock) {
        setup(s, clock, true);
        s.next_tx(ADMIN);
        issuance::create_asset(
            test_utils::create_one_time_witness<DLMM_ASSET_Y>(),
            6,
            b"DAY",
            b"Dlmm Asset Y",
            b"dlmm adapter test asset y",
            b"https://example.com/y.svg",
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );
        s.next_tx(ADMIN);
        let registry_y = s.take_shared<ComplianceRegistry<DLMM_ASSET_Y>>();
        let mut regulated = s.take_shared<RegulatedAssetRegistry>();
        regulated_registry::register_regulated_asset<DLMM_ASSET_Y>(
            &mut regulated,
            &registry_y,
            s.ctx(),
        );
        ts::return_shared(registry_y);
        ts::return_shared(regulated);
    }

    /// Issuer mints X to recipient (real path: cr::mint includes pause flag and KYC self-validation).
    fun mint_x(s: &mut Scenario, clock: &Clock, recipient: address, amount: u64) {
        s.next_tx(ADMIN);
        let mut registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let dl = s.take_shared<DenyList>();
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, amount, recipient, clock, s.ctx());
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(dl);
    }

    // === Pass-through side: prove + inflow/consume/outflow round-trip
    // reconciliation under the authorized DlmmAdapter witness ===

    /// Regulated-leg proof passes + the envelope constructor's to_coin gate
    /// (DlmmAdapter witness) passes with a gross ledger debit → the envelope is
    /// consumed under the matching witness (Q4) → the Outflow unloader's
    /// from_coin gate re-credits the ledger and the Token lands only at sender
    /// (INV-7/INV-16). This sequence is the module-level portion of each unified
    /// operation surrounding the DLMM call (inflow/consume via the production
    /// gates; consumption goes through the consume_inflow_for_testing exit since
    /// the operation functions — the real consumers — are Pool-blocked locally).
    #[test]
    fun eligibility_and_gate_round_trip_with_authorized_witness() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        // Per-leg eligibility proof (the first step of every unified operation PTB)
        let _proof = flows::prove_regulated_leg<DLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        // Envelope construction: to_coin gate, witness = DlmmAdapter, gross ledger debit
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let token = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        let flow = adapter::inflow_from_token(
            token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        assert!(flows::inflow_value(&flow) == MINT);
        assert!(flows::inflow_regulated(&flow));
        assert!(rl::balance_of(&ledger, ALICE) == 0);
        assert!(rl::total_supply(&ledger) == 0);
        // Consume under the matching DlmmAdapter witness (the exact call every
        // operation function opens with; Q4 binding satisfied)
        let (bal, is_regulated) = adapter::consume_inflow_for_testing(flow);
        assert!(is_regulated);
        // Unload: from_coin gate re-credits the ledger (change/output reclaim path)
        flows::outflow_to_token(
            flows::new_outflow(bal), &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        assert!(rl::balance_of(&ledger, ALICE) == MINT);
        assert!(rl::total_supply(&ledger) == MINT);
        ts::return_shared(regulated);
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(policy);
        ts::return_shared(kyc_reg);

        s.next_tx(ALICE);
        // Token lands only at sender (INV-16: failing to take aborts)
        let token_back = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        assert!(token_back.value() == MINT);
        ts::return_to_address(ALICE, token_back);
        clock.destroy_for_testing();
        s.end();
    }

    // === Realized-output floor (ADP-H2 + remove_liquidity min_amount): the guard
    // shared by both swap cores and remove_liquidity's per-leg floors. All real
    // paths take &mut Pool (non-constructible locally, see module header), so the
    // floor is exercised directly via the #[test_only] guard exit, which runs the
    // exact assert! the cores / remove entry run after the realized output is
    // known. ===

    /// Guard satisfied: realized output >= the floor (including the equal
    /// boundary and the min == 0 / exact-out consistent-value case) passes.
    #[test]
    fun swap_min_amount_out_satisfied() {
        // realized output strictly above the floor
        adapter::assert_min_amount_out_for_testing(1_000, 999);
        // equal boundary (>= is satisfied)
        adapter::assert_min_amount_out_for_testing(1_000, 1_000);
        // min == 0 (no floor) always passes
        adapter::assert_min_amount_out_for_testing(0, 0);
    }

    /// Guard violated on a swap: realized output below min_amount_out aborts
    /// with EInsufficientOutput (8303), the ADP-H2 slippage bound.
    #[test, expected_failure(
        abort_code = 8303,
        location = lockstream_adapters::dlmm_adapter,
    )]
    fun swap_below_min_amount_out_rejected() {
        // realized output 999 < requested floor 1_000 → 8303
        adapter::assert_min_amount_out_for_testing(999, 1_000);
    }

    /// Guard violated on remove_liquidity: the unified remove entry asserts the
    /// caller-supplied min_amount_a / min_amount_b on each realized leg output
    /// with this exact guard (the DLMM protocol remove has no slippage variant,
    /// unlike CLMM's remove_liquidity_with_slippage, so the floor lives in this
    /// module) — a leg output below its floor aborts 8303.
    #[test, expected_failure(
        abort_code = 8303,
        location = lockstream_adapters::dlmm_adapter,
    )]
    fun remove_liquidity_below_min_amount_rejected() {
        // realized leg output 499 < the leg floor 500 → 8303
        adapter::assert_min_amount_out_for_testing(499, 500);
    }

    // === Withdrawal unloaders (ADP-M2 / ADP-H1, absorbed into flows 8402): a
    // lockstream-regulated security must not leave as a bare Coin on a
    // single-sided / reward path. The operation functions reach the unloaders
    // only after a &mut Pool interaction (non-constructible locally), so the
    // gate is exercised on a directly constructed Outflow (flows::new_outflow
    // is package-internal and callable from this test module), which runs the
    // exact unloader call the PTB runs on every produced envelope. ===

    /// A non-regulated asset passes the bare-Coin unloader: an asset that was
    /// never recorded in the RegulatedAssetRegistry (is_regulated == false) is
    /// emitted as a Coin to sender without aborting (the common case for every
    /// positive single-sided path).
    #[test]
    fun unregulated_asset_emitted_as_coin() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);

        s.next_tx(ALICE);
        let reg = s.take_shared<RegulatedAssetRegistry>();
        // OPEN_USD is never registered as regulated → gate passes.
        let out = flows::new_outflow(balance::create_for_testing<OPEN_USD>(MINT));
        flows::outflow_to_coin(out, &reg, s.ctx());
        ts::return_shared(reg);

        s.next_tx(ALICE);
        // Coin lands only at sender (INV-16)
        let coin_out = s.take_from_address<Coin<OPEN_USD>>(ALICE);
        assert!(coin_out.value() == MINT);
        ts::return_to_address(ALICE, coin_out);
        clock.destroy_for_testing();
        s.end();
    }

    /// A lockstream-regulated security must not be emitted as a bare Coin:
    /// X is recorded in the RegulatedAssetRegistry (fixture), so the bare-Coin
    /// unloader aborts with EOutflowAssetRegulated (8402 — absorbing the old
    /// dlmm 8304 ERegulatedAsset of send_or_destroy, ADR-016 §7.5). The
    /// regulated asset has to leave through outflow_to_token instead.
    #[test, expected_failure(abort_code = 8402, location = lockstream_adapters::flows)]
    fun regulated_asset_emission_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);

        // Attempting to emit Coin<DLMM_ASSET_X> through the bare-Coin unloader
        // (the exact call a PTB would make on a produced envelope) aborts.
        s.next_tx(ALICE);
        let reg = s.take_shared<RegulatedAssetRegistry>();
        let out = flows::new_outflow(balance::create_for_testing<DLMM_ASSET_X>(MINT));
        flows::outflow_to_coin(out, &reg, s.ctx());
        abort 0
    }

    // === Rejection paths (INV-13 fail-closed; all abort at the interception
    // layer before any DLMM call could happen) ===

    /// No KYC: decision-chain step 1, entry does not exist (kyc 3002) inside
    /// the regulated-leg proof constructor.
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun caller_without_kyc_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);

        s.next_tx(BOB);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof = flows::prove_regulated_leg<DLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// KYC revoked: decision-chain step 2, revoked (kyc 3003) — position freeze-in-place
    /// semantics (INV-13: re-checked on every operation via the mandatory LegProof;
    /// revocation blocks all adapter ops).
    #[test, expected_failure(abort_code = 3003, location = lockstream::kyc)]
    fun revoked_kyc_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);

        s.next_tx(ADMIN);
        {
            let mut kyc_reg = s.take_shared<KycRegistry>();
            kyc::revoke(&mut kyc_reg, ALICE, &clock, s.ctx());
            ts::return_shared(kyc_reg);
        };

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof = flows::prove_regulated_leg<DLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// KYC expired: decision-chain step 3, expired (kyc 3004); unblock is computed from current Clock.
    #[test, expected_failure(abort_code = 3004, location = lockstream::kyc)]
    fun expired_kyc_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);
        clock.set_for_testing(EXPIRES + 1);

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof = flows::prove_regulated_leg<DLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Frozen-table hit: flows 8405 EProverFrozen (absorbing the old dlmm 8300
    /// ESenderFrozen; KYC still valid — freeze is an independent check, §5.5).
    #[test, expected_failure(abort_code = 8405, location = lockstream_adapters::flows)]
    fun frozen_caller_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);

        s.next_tx(ADMIN);
        {
            let mut registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
            cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());
            ts::return_shared(registry);
        };

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof = flows::prove_regulated_leg<DLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Unauthorized witness: the envelope constructor's to_coin gate rejects
    /// (rules 5005; Phase 1 semantics unchanged across packages).
    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun unauthorized_witness_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        // Do not authorize DlmmAdapter
        setup(&mut s, &clock, false);
        mint_x(&mut s, &clock, ALICE, MINT);

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        let _flow = adapter::inflow_from_token(
            token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        abort 0
    }

    /// Locked: IPO claim writes into the lock table (fully-locked tranche); the
    /// envelope constructor's to_coin gate rejects based on transferable balance
    /// (rules 5004, §7.4 prevents locked positions from escaping via DeFi).
    /// Full real path: create_offering → subscribe → close → claim.
    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun locked_tokens_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);

        // ADMIN (Issuer): create a fully-locked offering
        s.next_tx(ADMIN);
        {
            let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
            offering::create_offering<DLMM_ASSET_X, OPEN_USD>(
                &registry,
                open_requirement(),
                0,
                1_000,
                1_000,
                1,
                1,
                0,
                1_000_000,
                0,
                false,
                0,
                vector[offering::new_tranche(500_000_000, 10_000)],
                &clock,
                s.ctx(),
            );
            ts::return_shared(registry);
        };

        // ALICE: subscribe → subscription window closes → close → claim (receives 1000 fully-locked Tokens)
        s.next_tx(ALICE);
        {
            let mut off = s.take_shared<Offering<DLMM_ASSET_X, OPEN_USD>>();
            let mut registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
            let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
            let kyc_reg = s.take_shared<KycRegistry>();
            let dl = s.take_shared<DenyList>();
            offering::subscribe(
                &mut off,
                &registry,
                &kyc_reg,
                &dl,
                coin::mint_for_testing<OPEN_USD>(1_000, s.ctx()),
                &clock,
                s.ctx(),
            );
            clock.set_for_testing(1_000);
            offering::close(&mut off, &dl, &clock, s.ctx());
            offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
            assert!(rl::balance_of(&ledger, ALICE) == 1_000);
            ts::return_shared(off);
            ts::return_shared(registry);
            ts::return_shared(ledger);
            ts::return_shared(kyc_reg);
            ts::return_shared(dl);
        };

        // Locked Token enters the to_coin gate at envelope construction:
        // transferable balance = 1000 − 1000 = 0 → 5004
        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let _flow = adapter::inflow_from_token(
            token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        abort 0
    }

    // === H-A1 regression (ADR-016 §6 / sketch §C scenario 3): dual-regulated
    // pair, user frozen on the Y leg only. Old world: the `_tc` shell showing
    // only X's registry silently passed. New world: BOTH construction routes
    // for the Y proof are closed before any DLMM operation is reachable (the
    // proofs are pure flows constructors — no Pool needed to prove closure). ===

    /// Bypass attempt A (play by the rules: show a regulated proof for Y) →
    /// prove_regulated_leg<Y> hits the freeze table → 8405 EProverFrozen
    /// (≡ the old shells' 8300 ESenderFrozen, now unskippable).
    #[test, expected_failure(abort_code = 8405, location = lockstream_adapters::flows)]
    fun ha1_frozen_on_y_regulated_proof_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_xy(&mut s, &clock);

        // Freeze ALICE on the Y-side registry only (she is clean on X).
        s.next_tx(ADMIN);
        {
            let mut registry_y = s.take_shared<ComplianceRegistry<DLMM_ASSET_Y>>();
            cr::freeze_address(&mut registry_y, ALICE, &clock, s.ctx());
            ts::return_shared(registry_y);
        };

        s.next_tx(ALICE);
        let registry_x = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let registry_y = s.take_shared<ComplianceRegistry<DLMM_ASSET_Y>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof_x =
            flows::prove_regulated_leg<DLMM_ASSET_X>(&registry_x, &kyc_reg, &clock, s.ctx());
        // Y-leg eligibility cannot be skipped: frozen → 8405; every operation
        // function on Pool<X, Y> is unreachable.
        let _proof_y =
            flows::prove_regulated_leg<DLMM_ASSET_Y>(&registry_y, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Bypass attempt B (claim Y is an open leg — the old world's H-A1 winning path) →
    /// prove_open_leg<Y> hits the RegulatedAssetRegistry → 8400 ELegAssetRegulated.
    #[test, expected_failure(abort_code = 8400, location = lockstream_adapters::flows)]
    fun ha1_frozen_on_y_open_proof_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_xy(&mut s, &clock);

        s.next_tx(ADMIN);
        {
            let mut registry_y = s.take_shared<ComplianceRegistry<DLMM_ASSET_Y>>();
            cr::freeze_address(&mut registry_y, ALICE, &clock, s.ctx());
            ts::return_shared(registry_y);
        };

        s.next_tx(ALICE);
        let registry_x = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof_x =
            flows::prove_regulated_leg<DLMM_ASSET_X>(&registry_x, &kyc_reg, &clock, s.ctx());
        // Y is registered: the open-leg constructor refuses → 8400.
        let _proof_y = flows::prove_open_leg<DLMM_ASSET_Y>(&regulated, s.ctx());
        abort 0
    }

    /// Leg-coverage assertion: swapped proofs (asset mismatch against the
    /// generic type arguments) → 8403. The DLMM operation entries open with
    /// this exact flows::assert_legs<A, B> call but take &mut Pool
    /// (non-constructible locally), so the assertion is driven through the
    /// package-internal flows::assert_legs equivalent exit (same code path the
    /// CLMM tests reach through the real operation function).
    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun swapped_proofs_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let proof_x = flows::prove_regulated_leg<DLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_usd = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        // Legs swapped: the A leg expects DLMM_ASSET_X but gets the OPEN_USD proof.
        flows::assert_legs<DLMM_ASSET_X, OPEN_USD>(&proof_usd, &proof_x, s.ctx());
        abort 0
    }

    // === Q4 adapter binding: an Inflow constructed under the DlmmAdapter
    // witness may not be consumed by a different adapter's witness
    // (8406 EInflowAdapterMismatch) ===

    /// The DlmmAdapter-bound envelope from dlmm_adapter::inflow_from_token is
    /// consumed with a foreign witness via the package-internal
    /// flows::consume_inflow (the operation functions — the real consumers —
    /// are Pool-blocked locally): the Q4 binding assertion refuses → 8406.
    #[test, expected_failure(abort_code = 8406, location = lockstream_adapters::flows)]
    fun inflow_consumed_by_other_adapter_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        // Envelope bound to DlmmAdapter (Q4: adapter = Some(DlmmAdapter))
        let flow = adapter::inflow_from_token(
            token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        // A different adapter witness cannot consume it → 8406.
        let (_bal, _regulated) = flows::consume_inflow(RogueAdapter {}, flow);
        abort 0
    }

    // === New model coverage: official adapter (default-on) + per-asset deny override ===

    /// Default-on: DlmmAdapter is registered as an official adapter with no per-asset
    /// override → inflow_from_token succeeds; the inflow is consumed via the
    /// consume_inflow_for_testing exit (real operation functions are Pool-blocked locally).
    #[test]
    fun official_adapter_no_override_inflow_succeeds() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        // authorize=true → register_official_adapter<DlmmAdapter>, no per-asset override
        setup(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        // No per-asset override: default-on → succeeds
        let flow = adapter::inflow_from_token(
            token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        assert!(flows::inflow_value(&flow) == MINT);
        let (bal, _reg) = adapter::consume_inflow_for_testing(flow);
        flows::outflow_to_token(
            flows::new_outflow(bal), &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        ts::return_shared(registry);
        ts::return_shared(regulated);
        ts::return_shared(ledger);
        ts::return_shared(policy);
        ts::return_shared(kyc_reg);

        s.next_tx(ALICE);
        let token_back = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        assert!(token_back.value() == MINT);
        ts::return_to_address(ALICE, token_back);
        clock.destroy_for_testing();
        s.end();
    }

    /// Per-asset deny overrides official: DlmmAdapter is registered as official
    /// but a per-asset deny override for DLMM_ASSET_X is set → inflow_from_token
    /// aborts EAdapterNotAuthorized (5005).
    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun per_asset_deny_overrides_official_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);

        // Guardian sets a per-asset deny override for DlmmAdapter on DLMM_ASSET_X
        s.next_tx(ADMIN);
        {
            let mut registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
            cr::deny_adapter<DLMM_ASSET_X, DlmmAdapter>(&mut registry, &clock, s.ctx());
            ts::return_shared(registry);
        };

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<DLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let mut ledger = s.take_shared<RightsLedger<DLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<DLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<DLMM_ASSET_X>>(ALICE);
        // deny override wins over official registration → 5005
        let _flow = adapter::inflow_from_token(
            token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
        );
        abort 0
    }
}
