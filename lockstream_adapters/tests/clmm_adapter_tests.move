/// Restricted-asset OTW (dedicated to CLMM adapter tests; uppercase module name matching struct name + drop-only = valid OTW).
#[test_only]
module lockstream_adapters::clmm_asset_x {
    public struct CLMM_ASSET_X has drop {}
}

/// Second restricted-asset OTW (used for dual-regulated-pair tests).
#[test_only]
module lockstream_adapters::clmm_asset_y {
    public struct CLMM_ASSET_Y has drop {}
}

/// §9.2 CLMM adapter full-real-path tests (ADR-016 unified interface).
///
/// Fixture scope:
/// - lockstream side fully real: issuance::create_asset bootstraps real assets + kyc attest +
///   Guardian authorize_adapter<_, ClmmAdapter>, rules checks are real; regulated assets are
///   recorded in the RegulatedAssetRegistry inside the fixtures (operational premise,
///   ADR-016 §7.3: registration precedes authorize_adapter);
/// - CLMM pool is created directly via pool::new_for_test (factory::create_pool requires a
///   fee tier + pool-manager role + coin-type ordering, which is unrelated to the logic
///   under test, so it is downgraded to direct pool construction); all other fixtures
///   (rewarder vault / emission / flash_swap) are full real fixtures with no downgrade.
///
/// Call pattern under test (ADR-016 PTB collaboration, sequential calls inside one
/// test_scenario tx): prove_*_leg → inflow_* → operation → outflow_* unload.
/// Pool-shape parametrization (ADR-016 §8 matrix): dual regulated X/Y, single regulated
/// X/OPEN_USD, dual open OPEN_USD/OPEN_EUR — each shape covers at least one
/// add_liquidity + swap reconciliation positive path.
///
/// INV-7 return-value audit (at the signature level, noted here for auditors): all 8
/// public functions of clmm_adapter return (), ID, Inflow or Outflow envelopes; no
/// Coin/Token appears in any return signature; every produced amount leaves only as the
/// ability-less Outflow whose two unloaders deliver to ctx.sender() (the change/output
/// reconciliation tests in this file constitute the unit-verification portion of INV-7).
///
/// INV-16 ownership audit: Staker is delivered exclusively to ctx.sender() via
/// stakers::wrap_clmm_position (no recipient parameter); all output assertions in this
/// file use take_from_address(ALICE) — any output landing at another address causes the
/// test to fail.
#[test_only]
module lockstream_adapters::clmm_adapter_tests {
    use std::string;
    use cetus_clmm::config::{Self as clmm_config, GlobalConfig};
    use cetus_clmm::pool::{Self as clmm_pool, Pool};
    use cetus_clmm::rewarder;
    use cetus_clmm::rewarder::RewarderGlobalVault;
    use cetus_clmm::tick_math;
    use integer_mate::i32;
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
    use lockstream_adapters::clmm_adapter::{Self as adapter, ClmmAdapter};
    use lockstream_adapters::clmm_asset_x::CLMM_ASSET_X;
    use lockstream_adapters::clmm_asset_y::CLMM_ASSET_Y;
    use lockstream_adapters::flows;
    use lockstream_adapters::stakers::{Self, ClmmPositionStaker};

    /// Deployer = initial Issuer / KycAdmin / Guardian + all Cetus roles
    const ADMIN: address = @0xAD;
    /// KYC-verified user
    const ALICE: address = @0xA1;
    /// Address without KYC
    const BOB: address = @0xB0;

    const HK: u16 = 344;
    const EXPIRES: u64 = 1_000_000_000;
    const MINT: u64 = 1_000_000;
    /// Over the ±1000-tick range, DELTA liquidity requires ~48.8k deposit on each side (MINT covers this comfortably)
    const DELTA: u128 = 1_000_000;
    const TICK_SPACING: u32 = 100;
    const FEE_RATE: u64 = 2000;

    /// Open-side non-restricted asset (created directly via coin::mint_for_testing)
    public struct OPEN_USD has drop {}
    /// Second open asset (dual-open pool shape, ADR-016 §8 matrix)
    public struct OPEN_EUR has drop {}
    /// Mining reward coin (non-restricted)
    public struct REWARD_USD has drop {}

    /// A second adapter witness, never used by clmm_adapter — drives the Q4
    /// cross-adapter binding rejection (8406) end-to-end through the operation functions.
    public struct RogueAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    fun tick_lower(): u32 { i32::neg_from(1000).as_u32() }

    fun tick_upper(): u32 { i32::from(1000).as_u32() }

    fun init_price(): u128 { tick_math::get_sqrt_price_at_tick(i32::zero()) }

    // === Fixtures ===

    /// tx1 (ADMIN): KycRegistry + asset X + Cetus GlobalConfig/Pool<X, OPEN_USD>;
    /// tx2 (@0x0): DenyList; tx3 (ADMIN): issuer registration + attest ALICE +
    /// record X in the RegulatedAssetRegistry (registration precedes
    /// authorize_adapter, ADR-016 §7.3) + (optional) Guardian authorizes the
    /// ClmmAdapter witness.
    fun setup_x(s: &mut Scenario, clock: &Clock, authorize: bool) {
        kyc::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<CLMM_ASSET_X>(),
            0,
            b"CAX",
            b"Clmm Asset X",
            b"clmm adapter test asset x",
            b"https://example.com/x.svg",
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );
        let (cetus_cap, cetus_config) = clmm_config::new_global_config_for_test(s.ctx(), 2000);
        let pool = clmm_pool::new_for_test<CLMM_ASSET_X, OPEN_USD>(
            TICK_SPACING,
            init_price(),
            FEE_RATE,
            string::utf8(b""),
            0,
            clock,
            s.ctx(),
        );
        transfer::public_share_object(cetus_config);
        transfer::public_share_object(pool);
        transfer::public_transfer(cetus_cap, ADMIN);

        s.next_tx(@0x0);
        deny_list::create_for_testing(s.ctx());

        s.next_tx(ADMIN);
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 1, EXPIRES, clock, s.ctx());
        let mut registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut regulated = s.take_shared<RegulatedAssetRegistry>();
        // Without this entry every flows gate would fail open for X (H-1 residue);
        // registration precedes authorize_adapter (ADR-016 §7.3).
        regulated_registry::register_regulated_asset<CLMM_ASSET_X>(
            &mut regulated,
            &registry,
            s.ctx(),
        );
        if (authorize) {
            regulated_registry::register_official_adapter<ClmmAdapter>(&mut regulated, clock, s.ctx());
        };
        ts::return_shared(registry);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
    }

    /// Dual-regulated-asset fixture: asset X + Y, Pool<X, Y>, both legs registered in the
    /// RegulatedAssetRegistry (before authorize), witness authorization on both sides.
    fun setup_tt(s: &mut Scenario, clock: &Clock) {
        kyc::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<CLMM_ASSET_X>(),
            0,
            b"CAX",
            b"Clmm Asset X",
            b"clmm adapter test asset x",
            b"https://example.com/x.svg",
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );
        issuance::create_asset(
            test_utils::create_one_time_witness<CLMM_ASSET_Y>(),
            0,
            b"CAY",
            b"Clmm Asset Y",
            b"clmm adapter test asset y",
            b"https://example.com/y.svg",
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );
        let (cetus_cap, cetus_config) = clmm_config::new_global_config_for_test(s.ctx(), 2000);
        let pool = clmm_pool::new_for_test<CLMM_ASSET_X, CLMM_ASSET_Y>(
            TICK_SPACING,
            init_price(),
            FEE_RATE,
            string::utf8(b""),
            0,
            clock,
            s.ctx(),
        );
        transfer::public_share_object(cetus_config);
        transfer::public_share_object(pool);
        transfer::public_transfer(cetus_cap, ADMIN);

        s.next_tx(@0x0);
        deny_list::create_for_testing(s.ctx());

        s.next_tx(ADMIN);
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 1, EXPIRES, clock, s.ctx());
        let mut registry_x = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut registry_y = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
        let mut regulated = s.take_shared<RegulatedAssetRegistry>();
        // Both legs registered (ADR-016 §7.3: registration precedes authorize_adapter).
        regulated_registry::register_regulated_asset<CLMM_ASSET_X>(
            &mut regulated,
            &registry_x,
            s.ctx(),
        );
        regulated_registry::register_regulated_asset<CLMM_ASSET_Y>(
            &mut regulated,
            &registry_y,
            s.ctx(),
        );
        regulated_registry::register_official_adapter<ClmmAdapter>(&mut regulated, clock, s.ctx());
        ts::return_shared(registry_x);
        ts::return_shared(registry_y);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
    }

    /// Dual-open fixture: no lockstream asset at all, Pool<OPEN_USD, OPEN_EUR>.
    /// ALICE still gets a KYC entry (Q8 premise: every adapter operation event takes
    /// identity_id via kyc::identity_of — platform-level KYC is the usage precondition
    /// even on all-open pools; no asset-level Requirement exists for open assets).
    fun setup_open(s: &mut Scenario, clock: &Clock) {
        kyc::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        let (cetus_cap, cetus_config) = clmm_config::new_global_config_for_test(s.ctx(), 2000);
        let pool = clmm_pool::new_for_test<OPEN_USD, OPEN_EUR>(
            TICK_SPACING,
            init_price(),
            FEE_RATE,
            string::utf8(b""),
            0,
            clock,
            s.ctx(),
        );
        transfer::public_share_object(cetus_config);
        transfer::public_share_object(pool);
        transfer::public_transfer(cetus_cap, ADMIN);

        s.next_tx(ADMIN);
        let mut kyc_reg = s.take_shared<KycRegistry>();
        let issuer_id = kyc::register_issuer(&mut kyc_reg, ADMIN, clock, s.ctx());
        kyc::add_operator(&mut kyc_reg, issuer_id, ADMIN, clock, s.ctx());
        kyc::attest(&mut kyc_reg, ALICE, b"id-alice", HK, 1, EXPIRES, clock, s.ctx());
        ts::return_shared(kyc_reg);
    }

    /// Issuer mints X to recipient (real path: cr::mint includes pause-flag and KYC self-check).
    fun mint_x(s: &mut Scenario, clock: &Clock, recipient: address, amount: u64) {
        s.next_tx(ADMIN);
        let mut registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let dl = s.take_shared<DenyList>();
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, amount, recipient, clock, s.ctx());
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(dl);
    }

    fun mint_y(s: &mut Scenario, clock: &Clock, recipient: address, amount: u64) {
        s.next_tx(ADMIN);
        let mut registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_Y>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let dl = s.take_shared<DenyList>();
        cr::mint(&mut registry, &mut ledger, &kyc_reg, &dl, amount, recipient, clock, s.ctx());
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(kyc_reg);
        ts::return_shared(dl);
    }

    /// ALICE opens a position on Pool<X, OPEN_USD> via the unified entry
    /// (prove_regulated_leg<X> + prove_open_leg<OPEN_USD> → open_position;
    /// the Staker is delivered to ALICE). Returns the staker ID.
    fun open_x(s: &mut Scenario, clock: &Clock): ID {
        s.next_tx(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let staker_id = adapter::open_position(
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            tick_lower(),
            tick_upper(),
            clock,
            s.ctx(),
        );
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
        staker_id
    }

    /// ALICE opens a position and adds liquidity via the unified PTB sequence
    /// (prove × 2 → inflow × 2 → add_liquidity → outflow × 2 unload; precondition:
    /// mint_x(ALICE, MINT) already called). Returns (actual deposited a, actual deposited b).
    fun seed_position_x(s: &mut Scenario, clock: &Clock): (u64, u64) {
        open_x(s, clock);
        s.next_tx(ALICE);
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let (a0, b0) = pool_balances(&pool);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let in_a =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, clock, s.ctx());
        let in_b = flows::inflow_from_coin<OPEN_USD>(
            &regulated,
            coin::mint_for_testing<OPEN_USD>(MINT, s.ctx()),
        );
        let (rest_a, rest_b) = adapter::add_liquidity(
            &mut staker,
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            in_a,
            in_b,
            DELTA,
            clock,
            s.ctx(),
        );
        // Change unload (INV-7/INV-16): restricted side back to Token via the from_coin
        // gate; open side as Coin — both land only on sender.
        flows::outflow_to_token(rest_a, &policy, &registry, &mut ledger, &kyc_reg, clock, s.ctx());
        flows::outflow_to_coin(rest_b, &regulated, s.ctx());
        let (a1, b1) = pool_balances(&pool);
        ts::return_to_address(ALICE, staker);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(policy);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
        (a1 - a0, b1 - b0)
    }

    fun pool_balances<A, B>(pool: &Pool<A, B>): (u64, u64) {
        let (a, b) = clmm_pool::balances(pool);
        (a.value(), b.value())
    }

    // === Open position: Staker is delivered only to sender (INV-16) ===

    #[test]
    fun open_position_staker_lands_on_sender_only() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);

        let staker_id = open_x(&mut s, &clock);

        s.next_tx(ALICE);
        // Staker lands on ALICE (failure to take would abort = INV-16 violation)
        let staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        assert!(object::id(&staker) == staker_id);
        let pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        assert!(stakers::clmm_pool_id(&staker) == object::id(&pool));
        ts::return_to_address(ALICE, staker);
        ts::return_shared(pool);
        clock.destroy_for_testing();
        s.end();
    }

    // === Add liquidity (single regulated X/OPEN_USD): ledger debit = actual restricted
    // amount deposited + change returned through both unloaders (INV-7) ===

    #[test]
    fun add_liquidity_ledger_and_change_reconciliation() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);

        let (in_a, in_b) = seed_position_x(&mut s, &clock);
        assert!(in_a > 0 && in_b > 0);

        s.next_tx(ALICE);
        // Ledger debit = actual restricted amount deposited (to_coin gross MINT at envelope
        // construction − from_coin change re-credit at outflow_to_token unload)
        let ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        assert!(rl::balance_of(&ledger, ALICE) == MINT - in_a);
        assert!(rl::total_supply(&ledger) == MINT - in_a);
        // Restricted-side change is returned as Token to ALICE (INV-7: no restricted Coin exits the adapter)
        let change_token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        assert!(change_token.value() == MINT - in_a);
        // Open-side change is returned as Coin to ALICE (INV-16)
        let change_coin = s.take_from_address<Coin<OPEN_USD>>(ALICE);
        assert!(change_coin.value() == MINT - in_b);
        ts::return_to_address(ALICE, change_token);
        ts::return_to_address(ALICE, change_coin);
        ts::return_shared(ledger);
        clock.destroy_for_testing();
        s.end();
    }

    // === Remove liquidity: restricted-side output unloaded back to Token to sender ===

    #[test]
    fun remove_liquidity_returns_token_to_sender() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        let (in_a, _in_b) = seed_position_x(&mut s, &clock);

        s.next_tx(ALICE);
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let ledger_before = rl::balance_of(&ledger, ALICE);
        let (a0, b0) = pool_balances(&pool);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let (out_a, out_b) = adapter::remove_liquidity(
            &mut staker,
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            DELTA / 2,
            0,
            0,
            &clock,
            s.ctx(),
        );
        flows::outflow_to_token(out_a, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
        flows::outflow_to_coin(out_b, &regulated, s.ctx());
        let (a1, b1) = pool_balances(&pool);
        let (out_a_amt, out_b_amt) = (a0 - a1, b0 - b1);
        assert!(out_a_amt > 0 && out_a_amt <= in_a);
        // Restricted-side output is credited to the ledger via from_coin (INV-7)
        assert!(rl::balance_of(&ledger, ALICE) == ledger_before + out_a_amt);
        ts::return_to_address(ALICE, staker);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(policy);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);

        s.next_tx(ALICE);
        // Restricted-side output = Token delivered to ALICE; open-side output = Coin delivered to ALICE
        let token_out = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        assert!(token_out.value() == out_a_amt);
        let coin_out = s.take_from_address<Coin<OPEN_USD>>(ALICE);
        assert!(coin_out.value() == out_b_amt);
        ts::return_to_address(ALICE, token_out);
        ts::return_to_address(ALICE, coin_out);
        clock.destroy_for_testing();
        s.end();
    }

    // === Collect fee: restricted-side fee unloaded back to Token and credited to ledger ===

    #[test]
    fun collect_fee_restricted_fee_rewrapped() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        seed_position_x(&mut s, &clock);

        // a→b swap generates A-side fees (fee charged on the input side)
        s.next_tx(ALICE);
        {
            let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
            let config = s.take_shared<GlobalConfig>();
            let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
            let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
            let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
            let regulated = s.take_shared<RegulatedAssetRegistry>();
            let kyc_reg = s.take_shared<KycRegistry>();
            let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
            let proof_a =
                flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
            let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
            let in_a = adapter::inflow_from_token(
                token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
            );
            let (rest_in, swap_out) = adapter::swap_a2b(
                &config,
                &mut pool,
                &kyc_reg,
                proof_a,
                proof_b,
                in_a,
                true,
                10_000,
                tick_math::min_sqrt_price(),
                0,
                &clock,
                s.ctx(),
            );
            flows::outflow_to_token(rest_in, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
            flows::outflow_to_coin(swap_out, &regulated, s.ctx());
            ts::return_shared(pool);
            ts::return_shared(config);
            ts::return_shared(registry);
            ts::return_shared(ledger);
            ts::return_shared(policy);
            ts::return_shared(regulated);
            ts::return_shared(kyc_reg);
        };

        s.next_tx(ALICE);
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        // Expected fee (independent view, same scope as collect_fee(recalculate))
        let (fee_a, fee_b) = clmm_pool::calculate_and_update_fee(
            &config,
            &mut pool,
            stakers::clmm_position_id(&staker),
        );
        assert!(fee_a > 0 && fee_b == 0);
        let ledger_before = rl::balance_of(&ledger, ALICE);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let (out_a, out_b) = adapter::collect_fee(
            &mut staker,
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            &clock,
            s.ctx(),
        );
        assert!(flows::outflow_value(&out_a) == fee_a);
        flows::outflow_to_token(out_a, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
        // Zero-value open-side envelope is destroyed by the unloader (no Coin, no event noise)
        flows::outflow_to_coin(out_b, &regulated, s.ctx());
        // Restricted-side fee is wrapped back to Token via from_coin: ledger credit = fee_a (INV-7)
        assert!(rl::balance_of(&ledger, ALICE) == ledger_before + fee_a);
        ts::return_to_address(ALICE, staker);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(policy);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
        clock.destroy_for_testing();
        s.end();
    }

    // === swap a2b / b2a (single regulated X/OPEN_USD): ledger and object-layer reconciliation ===

    #[test]
    fun swap_a2b_then_b2a_reconciliation() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        seed_position_x(&mut s, &clock);

        // a2b: restricted in, open out (exact-in 10_000)
        s.next_tx(ALICE);
        let (pay_in, swap_out, ledger_after_a2b, token_before) = {
            let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
            let config = s.take_shared<GlobalConfig>();
            let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
            let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
            let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
            let regulated = s.take_shared<RegulatedAssetRegistry>();
            let kyc_reg = s.take_shared<KycRegistry>();
            let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
            let token_value = token.value();
            let ledger_before = rl::balance_of(&ledger, ALICE);
            let (a0, b0) = pool_balances(&pool);
            let proof_a =
                flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
            let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
            let in_a = adapter::inflow_from_token(
                token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx(),
            );
            let (rest_in, out) = adapter::swap_a2b(
                &config,
                &mut pool,
                &kyc_reg,
                proof_a,
                proof_b,
                in_a,
                true,
                10_000,
                tick_math::min_sqrt_price(),
                0,
                &clock,
                s.ctx(),
            );
            flows::outflow_to_token(rest_in, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
            flows::outflow_to_coin(out, &regulated, s.ctx());
            let (a1, b1) = pool_balances(&pool);
            let (pay, out_amt) = (a1 - a0, b0 - b1);
            // exact-in: gross amount deposited into pool (including fee) = specified input amount
            assert!(pay == 10_000);
            assert!(out_amt > 0);
            // Ledger debit = actual amount deposited (gross debited at envelope construction,
            // remainder re-credited at outflow_to_token unload)
            assert!(rl::balance_of(&ledger, ALICE) == ledger_before - pay);
            let ledger_now = rl::balance_of(&ledger, ALICE);
            ts::return_shared(pool);
            ts::return_shared(config);
            ts::return_shared(registry);
            ts::return_shared(ledger);
            ts::return_shared(policy);
            ts::return_shared(regulated);
            ts::return_shared(kyc_reg);
            (pay, out_amt, ledger_now, token_value)
        };

        // Output Coin<OPEN_USD> and change Token both land on ALICE (INV-16)
        s.next_tx(ALICE);
        let coin_out = s.take_from_address<Coin<OPEN_USD>>(ALICE);
        assert!(coin_out.value() == swap_out);
        let change_token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        assert!(change_token.value() == token_before - pay_in);
        ts::return_to_address(ALICE, change_token);

        // b2a: open in, restricted out (exact-in, swapping back all previous output)
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let (a0, _b0) = pool_balances(&pool);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let in_b = flows::inflow_from_coin<OPEN_USD>(&regulated, coin_out);
        let (rest_in, out) = adapter::swap_b2a(
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            in_b,
            true,
            swap_out,
            tick_math::max_sqrt_price(),
            0,
            &clock,
            s.ctx(),
        );
        // Exact-in consumes the full input: the remainder envelope is zero (destroyed)
        flows::outflow_to_coin(rest_in, &regulated, s.ctx());
        flows::outflow_to_token(out, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
        let (a1, _b1) = pool_balances(&pool);
        let out_a = a0 - a1;
        assert!(out_a > 0);
        // Restricted-side output is credited to ledger via from_coin (INV-7: Coin<T> never lands with user)
        assert!(rl::balance_of(&ledger, ALICE) == ledger_after_a2b + out_a);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(policy);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);

        s.next_tx(ALICE);
        let token_out = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        assert!(token_out.value() == out_a);
        ts::return_to_address(ALICE, token_out);
        clock.destroy_for_testing();
        s.end();
    }

    // === Slippage guard (ADP-H2): output below min_amount_out aborts (EInsufficientOutput 8203) ===

    /// Exact-in swap with min_amount_out set above the achievable output must
    /// abort with EInsufficientOutput (8203). Mirrors the a2b leg of
    /// swap_a2b_then_b2a_reconciliation but raises the slippage floor.
    #[test, expected_failure(
        abort_code = 8203,
        location = lockstream_adapters::clmm_adapter,
    )]
    fun swap_below_min_amount_out_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        seed_position_x(&mut s, &clock);

        s.next_tx(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let in_a =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        // Exact-in 10_000 yields an output well below MINT; set the floor to MINT to force the guard
        let (_rest_in, _out) = adapter::swap_a2b(
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            in_a,
            true,
            10_000,
            tick_math::min_sqrt_price(),
            MINT,
            &clock,
            s.ctx(),
        );
        abort 0
    }

    // === Insufficient input (8202, M-A1 backfill): supplied funds below the
    // add_liquidity_pay_amount owed to the protocol ===

    /// DELTA over the ±1000-tick range owes ~48.8k on each side; the open leg
    /// supplies only 10 → EInsufficientInput (8202) at the repay pre-check.
    #[test, expected_failure(
        abort_code = 8202,
        location = lockstream_adapters::clmm_adapter,
    )]
    fun add_liquidity_insufficient_input_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        open_x(&mut s, &clock);

        s.next_tx(ALICE);
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let in_a =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        // Open-side supply (10) is far below the ~48.8k owed for DELTA → 8202
        let in_b = flows::inflow_from_coin<OPEN_USD>(
            &regulated,
            coin::mint_for_testing<OPEN_USD>(10, s.ctx()),
        );
        let (_rest_a, _rest_b) = adapter::add_liquidity(
            &mut staker,
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            in_a,
            in_b,
            DELTA,
            &clock,
            s.ctx(),
        );
        abort 0
    }

    // === Dual-regulated pair X/Y: double gate, dual-ledger reconciliation
    // (≡ old `_tt` shells; ADR §8 matrix cell) ===

    #[test]
    fun tt_add_liquidity_and_swap_double_gate() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_tt(&mut s, &clock);
        mint_x(&mut s, &clock, ALICE, MINT);
        mint_y(&mut s, &clock, ALICE, MINT);

        // Open position (per-leg regulated proofs on both sides)
        s.next_tx(ALICE);
        {
            let mut pool = s.take_shared<Pool<CLMM_ASSET_X, CLMM_ASSET_Y>>();
            let config = s.take_shared<GlobalConfig>();
            let registry_x = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
            let registry_y = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
            let kyc_reg = s.take_shared<KycRegistry>();
            let proof_a =
                flows::prove_regulated_leg<CLMM_ASSET_X>(&registry_x, &kyc_reg, &clock, s.ctx());
            let proof_b =
                flows::prove_regulated_leg<CLMM_ASSET_Y>(&registry_y, &kyc_reg, &clock, s.ctx());
            adapter::open_position(
                &config,
                &mut pool,
                &kyc_reg,
                proof_a,
                proof_b,
                tick_lower(),
                tick_upper(),
                &clock,
                s.ctx(),
            );
            ts::return_shared(pool);
            ts::return_shared(config);
            ts::return_shared(registry_x);
            ts::return_shared(registry_y);
            ts::return_shared(kyc_reg);
        };

        // Add liquidity: both-side Tokens pass through the double gate into the pool;
        // each side's change is unloaded back to its own Token
        s.next_tx(ALICE);
        let (in_a, in_b) = {
            let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
            let mut pool = s.take_shared<Pool<CLMM_ASSET_X, CLMM_ASSET_Y>>();
            let config = s.take_shared<GlobalConfig>();
            let registry_x = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
            let registry_y = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
            let mut ledger_x = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
            let mut ledger_y = s.take_shared<RightsLedger<CLMM_ASSET_Y>>();
            let policy_x = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
            let policy_y = s.take_shared<TokenPolicy<CLMM_ASSET_Y>>();
            let regulated = s.take_shared<RegulatedAssetRegistry>();
            let kyc_reg = s.take_shared<KycRegistry>();
            let token_x = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
            let token_y = s.take_from_address<Token<CLMM_ASSET_Y>>(ALICE);
            let (a0, b0) = pool_balances(&pool);
            let proof_a =
                flows::prove_regulated_leg<CLMM_ASSET_X>(&registry_x, &kyc_reg, &clock, s.ctx());
            let proof_b =
                flows::prove_regulated_leg<CLMM_ASSET_Y>(&registry_y, &kyc_reg, &clock, s.ctx());
            let in_a = adapter::inflow_from_token(
                token_x, &policy_x, &registry_x, &regulated, &mut ledger_x, &kyc_reg, &clock, s.ctx(),
            );
            let in_b = adapter::inflow_from_token(
                token_y, &policy_y, &registry_y, &regulated, &mut ledger_y, &kyc_reg, &clock, s.ctx(),
            );
            let (rest_a, rest_b) = adapter::add_liquidity(
                &mut staker,
                &config,
                &mut pool,
                &kyc_reg,
                proof_a,
                proof_b,
                in_a,
                in_b,
                DELTA,
                &clock,
                s.ctx(),
            );
            flows::outflow_to_token(rest_a, &policy_x, &registry_x, &mut ledger_x, &kyc_reg, &clock, s.ctx());
            flows::outflow_to_token(rest_b, &policy_y, &registry_y, &mut ledger_y, &kyc_reg, &clock, s.ctx());
            let (a1, b1) = pool_balances(&pool);
            let (in_a, in_b) = (a1 - a0, b1 - b0);
            // Dual-ledger reconciliation: debit = each side's actual deposited amount
            assert!(rl::balance_of(&ledger_x, ALICE) == MINT - in_a);
            assert!(rl::balance_of(&ledger_y, ALICE) == MINT - in_b);
            ts::return_to_address(ALICE, staker);
            ts::return_shared(pool);
            ts::return_shared(config);
            ts::return_shared(registry_x);
            ts::return_shared(registry_y);
            ts::return_shared(ledger_x);
            ts::return_shared(ledger_y);
            ts::return_shared(policy_x);
            ts::return_shared(policy_y);
            ts::return_shared(regulated);
            ts::return_shared(kyc_reg);
            (in_a, in_b)
        };

        // swap a2b: X ledger debit = gross amount deposited, Y ledger credit = gross amount withdrawn (double gate)
        s.next_tx(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, CLMM_ASSET_Y>>();
        let config = s.take_shared<GlobalConfig>();
        let registry_x = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let registry_y = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
        let mut ledger_x = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let mut ledger_y = s.take_shared<RightsLedger<CLMM_ASSET_Y>>();
        let policy_x = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let policy_y = s.take_shared<TokenPolicy<CLMM_ASSET_Y>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token_x = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let (a0, b0) = pool_balances(&pool);
        let proof_a =
            flows::prove_regulated_leg<CLMM_ASSET_X>(&registry_x, &kyc_reg, &clock, s.ctx());
        let proof_b =
            flows::prove_regulated_leg<CLMM_ASSET_Y>(&registry_y, &kyc_reg, &clock, s.ctx());
        let in_x = adapter::inflow_from_token(
            token_x, &policy_x, &registry_x, &regulated, &mut ledger_x, &kyc_reg, &clock, s.ctx(),
        );
        let (rest_in, out) = adapter::swap_a2b(
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            in_x,
            true,
            10_000,
            tick_math::min_sqrt_price(),
            0,
            &clock,
            s.ctx(),
        );
        flows::outflow_to_token(rest_in, &policy_x, &registry_x, &mut ledger_x, &kyc_reg, &clock, s.ctx());
        flows::outflow_to_token(out, &policy_y, &registry_y, &mut ledger_y, &kyc_reg, &clock, s.ctx());
        let (a1, b1) = pool_balances(&pool);
        let (pay, out_amt) = (a1 - a0, b0 - b1);
        assert!(pay == 10_000 && out_amt > 0);
        assert!(rl::balance_of(&ledger_x, ALICE) == MINT - in_a - pay);
        assert!(rl::balance_of(&ledger_y, ALICE) == MINT - in_b + out_amt);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry_x);
        ts::return_shared(registry_y);
        ts::return_shared(ledger_x);
        ts::return_shared(ledger_y);
        ts::return_shared(policy_x);
        ts::return_shared(policy_y);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);

        // Output Token<Y> lands on ALICE (INV-7/INV-16: no restricted Coin exits the adapter)
        s.next_tx(ALICE);
        let token_y_out = s.take_from_address<Token<CLMM_ASSET_Y>>(ALICE);
        assert!(token_y_out.value() == out_amt);
        ts::return_to_address(ALICE, token_y_out);
        clock.destroy_for_testing();
        s.end();
    }

    // === Dual-open pool OPEN_USD/OPEN_EUR (ADR §8 matrix cell; new coverage —
    // the old shell world had no callable entry for an all-open pool) ===

    /// Both legs open: prove_open_leg × 2 + inflow_from_coin × 2 →
    /// add_liquidity / swap_a2b → outflow_to_coin × 2. Q8 premise: ALICE holds a
    /// KYC entry (platform-level), no asset-level Requirement is involved.
    #[test]
    fun open_pool_add_liquidity_and_swap_reconciliation() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_open(&mut s, &clock);

        // Open position via per-leg open proofs
        s.next_tx(ALICE);
        {
            let mut pool = s.take_shared<Pool<OPEN_USD, OPEN_EUR>>();
            let config = s.take_shared<GlobalConfig>();
            let regulated = s.take_shared<RegulatedAssetRegistry>();
            let kyc_reg = s.take_shared<KycRegistry>();
            let proof_a = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
            let proof_b = flows::prove_open_leg<OPEN_EUR>(&regulated, s.ctx());
            adapter::open_position(
                &config,
                &mut pool,
                &kyc_reg,
                proof_a,
                proof_b,
                tick_lower(),
                tick_upper(),
                &clock,
                s.ctx(),
            );
            ts::return_shared(pool);
            ts::return_shared(config);
            ts::return_shared(regulated);
            ts::return_shared(kyc_reg);
        };

        // Add liquidity: both legs as bare Coins through the not-registered gates
        s.next_tx(ALICE);
        let (in_a, in_b) = {
            let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
            let mut pool = s.take_shared<Pool<OPEN_USD, OPEN_EUR>>();
            let config = s.take_shared<GlobalConfig>();
            let regulated = s.take_shared<RegulatedAssetRegistry>();
            let kyc_reg = s.take_shared<KycRegistry>();
            let (a0, b0) = pool_balances(&pool);
            let proof_a = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
            let proof_b = flows::prove_open_leg<OPEN_EUR>(&regulated, s.ctx());
            let in_a = flows::inflow_from_coin<OPEN_USD>(
                &regulated,
                coin::mint_for_testing<OPEN_USD>(MINT, s.ctx()),
            );
            let in_b = flows::inflow_from_coin<OPEN_EUR>(
                &regulated,
                coin::mint_for_testing<OPEN_EUR>(MINT, s.ctx()),
            );
            let (rest_a, rest_b) = adapter::add_liquidity(
                &mut staker,
                &config,
                &mut pool,
                &kyc_reg,
                proof_a,
                proof_b,
                in_a,
                in_b,
                DELTA,
                &clock,
                s.ctx(),
            );
            flows::outflow_to_coin(rest_a, &regulated, s.ctx());
            flows::outflow_to_coin(rest_b, &regulated, s.ctx());
            let (a1, b1) = pool_balances(&pool);
            ts::return_to_address(ALICE, staker);
            ts::return_shared(pool);
            ts::return_shared(config);
            ts::return_shared(regulated);
            ts::return_shared(kyc_reg);
            (a1 - a0, b1 - b0)
        };
        assert!(in_a > 0 && in_b > 0);

        // Both legs' change lands on ALICE as Coins (INV-16)
        s.next_tx(ALICE);
        {
            let change_a = s.take_from_address<Coin<OPEN_USD>>(ALICE);
            assert!(change_a.value() == MINT - in_a);
            let change_b = s.take_from_address<Coin<OPEN_EUR>>(ALICE);
            assert!(change_b.value() == MINT - in_b);
            ts::return_to_address(ALICE, change_a);
            ts::return_to_address(ALICE, change_b);
        };

        // swap a2b: open in, open out (exact-in 10_000)
        s.next_tx(ALICE);
        let mut pool = s.take_shared<Pool<OPEN_USD, OPEN_EUR>>();
        let config = s.take_shared<GlobalConfig>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let (a0, b0) = pool_balances(&pool);
        let proof_a = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_EUR>(&regulated, s.ctx());
        let in_a = flows::inflow_from_coin<OPEN_USD>(
            &regulated,
            coin::mint_for_testing<OPEN_USD>(10_000, s.ctx()),
        );
        let (rest_in, out) = adapter::swap_a2b(
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            in_a,
            true,
            10_000,
            tick_math::min_sqrt_price(),
            0,
            &clock,
            s.ctx(),
        );
        flows::outflow_to_coin(rest_in, &regulated, s.ctx());
        flows::outflow_to_coin(out, &regulated, s.ctx());
        let (a1, b1) = pool_balances(&pool);
        let (pay, out_amt) = (a1 - a0, b0 - b1);
        assert!(pay == 10_000 && out_amt > 0);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);

        // Swap output lands on ALICE (INV-16; most recent Coin<OPEN_EUR> = swap output)
        s.next_tx(ALICE);
        let coin_out = s.take_from_address<Coin<OPEN_EUR>>(ALICE);
        assert!(coin_out.value() == out_amt);
        ts::return_to_address(ALICE, coin_out);
        clock.destroy_for_testing();
        s.end();
    }

    /// Q8 (ADR-016 §10, decided: option a): even on an all-open pool, the operation
    /// event takes identity_id via kyc::identity_of — an address without a KYC entry
    /// aborts 3002 (fail-closed; both open-leg proofs pass beforehand).
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun q8_open_pool_without_kyc_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_open(&mut s, &clock);

        s.next_tx(BOB);
        let mut pool = s.take_shared<Pool<OPEN_USD, OPEN_EUR>>();
        let config = s.take_shared<GlobalConfig>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        // Open-leg proofs carry no KYC check — they pass for BOB.
        let proof_a = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_EUR>(&regulated, s.ctx());
        // The event's identity_of(BOB) aborts 3002: platform-level KYC is the precondition.
        adapter::open_position(
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            tick_lower(),
            tick_upper(),
            &clock,
            s.ctx(),
        );
        abort 0
    }

    // === Collect reward: open reward Coin<R> unloaded to sender (INV-16) ===

    #[test]
    fun collect_reward_open_coin_lands_on_sender() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        seed_position_x(&mut s, &clock);

        // ADMIN (rewarder manager role): create vault + register reward coin + enable emission
        s.next_tx(ADMIN);
        {
            let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
            let config = s.take_shared<GlobalConfig>();
            let mut vault = rewarder::new_vault_for_test(s.ctx());
            rewarder::deposit_reward<REWARD_USD>(
                &config,
                &mut vault,
                balance::create_for_testing<REWARD_USD>(1_000_000),
            );
            clmm_pool::initialize_rewarder<CLMM_ASSET_X, OPEN_USD, REWARD_USD>(
                &config,
                &mut pool,
                s.ctx(),
            );
            // 1 token/s (Q64.64 fixed-point)
            clmm_pool::update_emission<CLMM_ASSET_X, OPEN_USD, REWARD_USD>(
                &config,
                &mut pool,
                &vault,
                1 << 64,
                &clock,
                s.ctx(),
            );
            transfer::public_share_object(vault);
            ts::return_shared(pool);
            ts::return_shared(config);
        };

        // Advance time by 1000s to accrue rewards
        clock.increment_for_testing(1_000_000);

        s.next_tx(ALICE);
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let mut vault = s.take_shared<RewarderGlobalVault>();
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let out = adapter::collect_reward<CLMM_ASSET_X, OPEN_USD, REWARD_USD>(
            &mut staker,
            &config,
            &mut pool,
            &mut vault,
            &kyc_reg,
            proof_a,
            proof_b,
            &clock,
            s.ctx(),
        );
        // Q6: R's form is decided by the unloader — REWARD_USD is unregistered → bare Coin path
        flows::outflow_to_coin(out, &regulated, s.ctx());
        ts::return_to_address(ALICE, staker);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
        ts::return_shared(vault);

        s.next_tx(ALICE);
        // Reward Coin<R> lands on ALICE (sole LP in the pool, 1000s × 1/s ≈ 1000)
        let reward = s.take_from_address<Coin<REWARD_USD>>(ALICE);
        assert!(reward.value() > 0);
        ts::return_to_address(ALICE, reward);
        clock.destroy_for_testing();
        s.end();
    }

    // === Regulated reward coin (Q6 decided: in scope; the unloader decides the form) ===

    /// Bare-Coin escape stays closed: a regulated reward R = CLMM_ASSET_X (registered)
    /// cannot leave through outflow_to_coin — 8402 EOutflowAssetRegulated at the
    /// unloader (≡ old 8204 ERegulatedAsset in send_or_destroy, absorbed by flows).
    #[test, expected_failure(abort_code = 8402, location = lockstream_adapters::flows)]
    fun collect_reward_regulated_to_bare_coin_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        seed_position_x(&mut s, &clock);

        // ADMIN (rewarder manager): emit the restricted asset CLMM_ASSET_X as the reward coin
        s.next_tx(ADMIN);
        {
            let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
            let config = s.take_shared<GlobalConfig>();
            let mut vault = rewarder::new_vault_for_test(s.ctx());
            rewarder::deposit_reward<CLMM_ASSET_X>(
                &config,
                &mut vault,
                balance::create_for_testing<CLMM_ASSET_X>(1_000_000),
            );
            clmm_pool::initialize_rewarder<CLMM_ASSET_X, OPEN_USD, CLMM_ASSET_X>(
                &config,
                &mut pool,
                s.ctx(),
            );
            clmm_pool::update_emission<CLMM_ASSET_X, OPEN_USD, CLMM_ASSET_X>(
                &config,
                &mut pool,
                &vault,
                1 << 64,
                &clock,
                s.ctx(),
            );
            transfer::public_share_object(vault);
            ts::return_shared(pool);
            ts::return_shared(config);
        };

        clock.increment_for_testing(1_000_000);

        s.next_tx(ALICE);
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let mut vault = s.take_shared<RewarderGlobalVault>();
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let out = adapter::collect_reward<CLMM_ASSET_X, OPEN_USD, CLMM_ASSET_X>(
            &mut staker,
            &config,
            &mut pool,
            &mut vault,
            &kyc_reg,
            proof_a,
            proof_b,
            &clock,
            s.ctx(),
        );
        // X is registered → the bare-Coin unloader refuses (8402)
        flows::outflow_to_coin(out, &regulated, s.ctx());
        abort 0
    }

    /// Q6 positive (scope expansion): the regulated reward R = CLMM_ASSET_X is unloaded
    /// through outflow_to_token's from_coin gate — ledger credited, Token lands on sender
    /// (the old shells' "reward coin must be an open asset" restriction is gone).
    #[test]
    fun collect_reward_regulated_via_token_gate() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        seed_position_x(&mut s, &clock);

        s.next_tx(ADMIN);
        {
            let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
            let config = s.take_shared<GlobalConfig>();
            let mut vault = rewarder::new_vault_for_test(s.ctx());
            rewarder::deposit_reward<CLMM_ASSET_X>(
                &config,
                &mut vault,
                balance::create_for_testing<CLMM_ASSET_X>(1_000_000),
            );
            clmm_pool::initialize_rewarder<CLMM_ASSET_X, OPEN_USD, CLMM_ASSET_X>(
                &config,
                &mut pool,
                s.ctx(),
            );
            clmm_pool::update_emission<CLMM_ASSET_X, OPEN_USD, CLMM_ASSET_X>(
                &config,
                &mut pool,
                &vault,
                1 << 64,
                &clock,
                s.ctx(),
            );
            transfer::public_share_object(vault);
            ts::return_shared(pool);
            ts::return_shared(config);
        };

        clock.increment_for_testing(1_000_000);

        s.next_tx(ALICE);
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let mut vault = s.take_shared<RewarderGlobalVault>();
        let ledger_before = rl::balance_of(&ledger, ALICE);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let out = adapter::collect_reward<CLMM_ASSET_X, OPEN_USD, CLMM_ASSET_X>(
            &mut staker,
            &config,
            &mut pool,
            &mut vault,
            &kyc_reg,
            proof_a,
            proof_b,
            &clock,
            s.ctx(),
        );
        let reward_amount = flows::outflow_value(&out);
        assert!(reward_amount > 0);
        // Q6: regulated reward goes through the from_coin gate — ledger credit + Token to sender
        flows::outflow_to_token(out, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
        assert!(rl::balance_of(&ledger, ALICE) == ledger_before + reward_amount);
        ts::return_to_address(ALICE, staker);
        ts::return_shared(pool);
        ts::return_shared(config);
        ts::return_shared(registry);
        ts::return_shared(ledger);
        ts::return_shared(policy);
        ts::return_shared(regulated);
        ts::return_shared(kyc_reg);
        ts::return_shared(vault);

        s.next_tx(ALICE);
        // Most recent Token<X> = the reward (created after the seed change Token)
        let reward_token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        assert!(reward_token.value() == reward_amount);
        ts::return_to_address(ALICE, reward_token);
        clock.destroy_for_testing();
        s.end();
    }

    // === Rejection paths (INV-13 fail-closed) ===

    /// No KYC: first step of the regulated-leg proof chain — entry does not exist (kyc 3002).
    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun no_kyc_regulated_proof_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);

        s.next_tx(BOB);
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    // === H-A1 regression (ADR-016 §6 / sketch §C scenario 3): dual-regulated pool,
    // user frozen on the Y leg only. Old world: the `_tc` shell showing only X's
    // registry silently passed. New world: BOTH construction routes for the Y proof
    // are closed, and a foreign-asset proof cannot stand in for Y. ===

    /// Bypass attempt A (play by the rules: show a regulated proof for Y) →
    /// prove_regulated_leg<Y> hits the freeze table → 8405 EProverFrozen
    /// (≡ the old shells' 8200 ESenderFrozen, now unskippable).
    #[test, expected_failure(abort_code = 8405, location = lockstream_adapters::flows)]
    fun ha1_frozen_on_y_regulated_proof_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_tt(&mut s, &clock);

        // Freeze ALICE on the Y-side registry only (she is clean on X).
        s.next_tx(ADMIN);
        {
            let mut registry_y = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
            cr::freeze_address(&mut registry_y, ALICE, &clock, s.ctx());
            ts::return_shared(registry_y);
        };

        s.next_tx(ALICE);
        let registry_x = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let registry_y = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof_x =
            flows::prove_regulated_leg<CLMM_ASSET_X>(&registry_x, &kyc_reg, &clock, s.ctx());
        // Y-leg eligibility cannot be skipped: frozen → 8405; every operation
        // function on Pool<X, Y> is unreachable.
        let _proof_y =
            flows::prove_regulated_leg<CLMM_ASSET_Y>(&registry_y, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Bypass attempt B (claim Y is an open leg — the old world's H-A1 winning path) →
    /// prove_open_leg<Y> hits the RegulatedAssetRegistry → 8400 ELegAssetRegulated.
    #[test, expected_failure(abort_code = 8400, location = lockstream_adapters::flows)]
    fun ha1_frozen_on_y_open_proof_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_tt(&mut s, &clock);

        s.next_tx(ADMIN);
        {
            let mut registry_y = s.take_shared<ComplianceRegistry<CLMM_ASSET_Y>>();
            cr::freeze_address(&mut registry_y, ALICE, &clock, s.ctx());
            ts::return_shared(registry_y);
        };

        s.next_tx(ALICE);
        let registry_x = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let _proof_x =
            flows::prove_regulated_leg<CLMM_ASSET_X>(&registry_x, &kyc_reg, &clock, s.ctx());
        // Y is registered: the open-leg constructor refuses → 8400.
        let _proof_y = flows::prove_open_leg<CLMM_ASSET_Y>(&regulated, s.ctx());
        abort 0
    }

    /// assert_legs coverage: swapped proofs (asset mismatch against the generic type
    /// arguments) fed to swap_a2b → 8403 before any pool interaction.
    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun swap_swapped_proofs_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);

        s.next_tx(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let proof_x = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_usd = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let in_a =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        // Legs swapped: the A leg expects CLMM_ASSET_X but gets the OPEN_USD proof.
        let (_rest_in, _out) = adapter::swap_a2b<CLMM_ASSET_X, OPEN_USD>(
            &config,
            &mut pool,
            &kyc_reg,
            proof_usd,
            proof_x,
            in_a,
            true,
            10_000,
            tick_math::min_sqrt_price(),
            0,
            &clock,
            s.ctx(),
        );
        abort 0
    }

    // === Q4 adapter binding: an Inflow constructed by a different adapter witness may
    // not be consumed by clmm_adapter operation functions (8406 EInflowAdapterMismatch) ===

    #[test, expected_failure(abort_code = 8406, location = lockstream_adapters::flows)]
    fun swap_inflow_from_other_adapter_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        // Register rogue witness as official adapter (so verify_to_coin passes and the test
        // isolates the Q4 binding assertion in consume_inflow).
        s.next_tx(ADMIN);
        {
            let mut regulated = s.take_shared<RegulatedAssetRegistry>();
            regulated_registry::register_official_adapter<RogueAdapter>(&mut regulated, &clock, s.ctx());
            ts::return_shared(regulated);
        };
        mint_x(&mut s, &clock, ALICE, MINT);

        s.next_tx(ALICE);
        let mut pool = s.take_shared<Pool<CLMM_ASSET_X, OPEN_USD>>();
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        // Same-package test module can drive the package-internal witness-generic
        // constructor with a foreign witness; the operation function must reject it.
        let flow = flows::inflow_from_token(
            RogueAdapter {},
            token,
            &policy,
            &registry,
            &regulated,
            &mut ledger,
            &kyc_reg,
            &clock,
            s.ctx(),
        );
        let (_rest_in, _out) = adapter::swap_a2b(
            &config,
            &mut pool,
            &kyc_reg,
            proof_a,
            proof_b,
            flow,
            true,
            10_000,
            tick_math::min_sqrt_price(),
            0,
            &clock,
            s.ctx(),
        );
        abort 0
    }

    /// Unauthorized witness: to_coin gate rejects at envelope construction (rules 5005).
    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun unauthorized_witness_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        // Do not authorize ClmmAdapter
        setup_x(&mut s, &clock, false);
        mint_x(&mut s, &clock, ALICE, MINT);

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let _flow =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Tokens locked: IPO claim writes into the lock table (fully-locked tranche); the
    /// to_coin gate inside the envelope constructor rejects based on transferable balance
    /// (rules 5004, §7.4 prevents locked tokens from escaping via DeFi). Full real path:
    /// create_offering → subscribe → close → claim.
    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun locked_tokens_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);

        // ADMIN (Issuer): create a fully-locked offering
        s.next_tx(ADMIN);
        {
            let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
            offering::create_offering<CLMM_ASSET_X, OPEN_USD>(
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

        // ALICE: subscribe → window closes → close → claim (receives 1000 fully-locked Tokens)
        s.next_tx(ALICE);
        {
            let mut off = s.take_shared<Offering<CLMM_ASSET_X, OPEN_USD>>();
            let mut registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
            let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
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

        // Locked Tokens enter the to_coin gate at envelope construction:
        // transferable balance = 1000 − 1000 = 0 → 5004
        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let _flow =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Staker and pool do not match: adapter 8201 (fail-closed pre-check).
    #[test, expected_failure(
        abort_code = 8201,
        location = lockstream_adapters::clmm_adapter,
    )]
    fun pool_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);
        open_x(&mut s, &clock);

        s.next_tx(ALICE);
        // A different pool for the same coin pair (index 1, does not match staker.pool_id)
        let mut other_pool = clmm_pool::new_for_test<CLMM_ASSET_X, OPEN_USD>(
            TICK_SPACING,
            init_price(),
            FEE_RATE,
            string::utf8(b""),
            1,
            &clock,
            s.ctx(),
        );
        let mut staker = s.take_from_address<ClmmPositionStaker>(ALICE);
        let config = s.take_shared<GlobalConfig>();
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        let proof_a = flows::prove_regulated_leg<CLMM_ASSET_X>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_b = flows::prove_open_leg<OPEN_USD>(&regulated, s.ctx());
        let in_a =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        let in_b = flows::inflow_from_coin<OPEN_USD>(
            &regulated,
            coin::mint_for_testing<OPEN_USD>(MINT, s.ctx()),
        );
        let (_rest_a, _rest_b) = adapter::add_liquidity(
            &mut staker,
            &config,
            &mut other_pool,
            &kyc_reg,
            proof_a,
            proof_b,
            in_a,
            in_b,
            DELTA,
            &clock,
            s.ctx(),
        );
        abort 0
    }

    // === New model coverage: official adapter (default-on) + per-asset deny override ===

    // (Default-on positive path — official adapter + no per-asset override → inflow
    //  succeeds — is already exercised by every round-trip test above, whose `setup_x`
    //  registers ClmmAdapter as official. A standalone variant is omitted because the
    //  ClmmAdapter witness has no public constructor and clmm_adapter exposes no
    //  test-only consume exit, so the resulting Inflow cannot be disposed of in-test
    //  without a real pool operation.)

    /// Per-asset deny overrides official: ClmmAdapter is registered as official
    /// but a per-asset deny override for CLMM_ASSET_X is set → inflow_from_token
    /// aborts EAdapterNotAuthorized (5005).
    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun per_asset_deny_overrides_official_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        setup_x(&mut s, &clock, true);
        mint_x(&mut s, &clock, ALICE, MINT);

        // Guardian sets a per-asset deny override for ClmmAdapter on CLMM_ASSET_X
        s.next_tx(ADMIN);
        {
            let mut registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
            cr::deny_adapter<CLMM_ASSET_X, ClmmAdapter>(&mut registry, &clock, s.ctx());
            ts::return_shared(registry);
        };

        s.next_tx(ALICE);
        let registry = s.take_shared<ComplianceRegistry<CLMM_ASSET_X>>();
        let regulated = s.take_shared<RegulatedAssetRegistry>();
        let mut ledger = s.take_shared<RightsLedger<CLMM_ASSET_X>>();
        let policy = s.take_shared<TokenPolicy<CLMM_ASSET_X>>();
        let kyc_reg = s.take_shared<KycRegistry>();
        let token = s.take_from_address<Token<CLMM_ASSET_X>>(ALICE);
        // deny override wins over official registration → 5005
        let _flow =
            adapter::inflow_from_token(token, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        abort 0
    }
}
