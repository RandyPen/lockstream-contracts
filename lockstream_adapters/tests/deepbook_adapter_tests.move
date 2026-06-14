/// Restricted-asset OTW (exclusive to DeepBook adapter tests).
#[test_only]
module lockstream_adapters::db_asset {
    public struct DB_ASSET has drop {}
}

/// Second restricted-asset OTW (used for dual-regulated-pool tests:
/// a `Pool<DB_ASSET, DB_ASSET2>` where BOTH legs are lockstream-gated).
#[test_only]
module lockstream_adapters::db_asset2 {
    public struct DB_ASSET2 has drop {}
}

/// §9.2 DeepBook adapter full-real-path tests (ADR-016 unified interface).
///
/// Fixture scope:
/// - lockstream side fully real: issuance::create_asset bootstraps a real asset + kyc attest +
///   platform-admin register_official_adapter<DeepBookAdapter> (§3 global official set),
///   rules checks are real; the regulated assets are recorded in the RegulatedAssetRegistry
///   inside the fixtures (operational premise, ADR-016 §7.3);
/// - DeepBook side uses its own #[test_only] fixtures (registry::test_registry +
///   get_admin_cap_for_testing) via create_pool_admin to bootstrap a **whitelisted pool**
///   (zero fee rate, no DEEP price feed required). Non-whitelisted pools require a DEEP
///   reference pool + price-feed data stream, which belongs to DeepBook's own fee mechanism
///   and is unrelated to the adapter's tested logic (per-leg proof gate + envelope form
///   conversion + custody boundary); therefore they are not bootstrapped under the
///   "heavy-fixture downgrade" policy (the pay_with_deep parameter is still passed through
///   end-to-end and handled by DeepBook's own source code).
///
/// Call pattern under test (ADR-016 PTB collaboration, sequential calls inside one
/// test_scenario tx): prove_*_leg → inflow_* → operation → outflow_* unload.
///
/// INV-16 signature audit (structural, per function): all 10 public functions of
/// deepbook_adapter carry no recipient parameter; the only path producing an owned object
/// is new_balance_manager (stakers::wrap_balance_manager → transfer to ctx.sender());
/// withdraw returns the ability-less Outflow envelope whose only unloaders
/// (flows::outflow_to_token / outflow_to_coin) deliver to ctx.sender(); all other
/// functions keep funds in BM/pool custody throughout, producing no object output.
/// Runtime ownership assertions are verified in staker_lands_on_sender_only /
/// regulated_deposit_withdraw_roundtrip / open_deposit_withdraw_roundtrip /
/// market_order_fill_then_regulated_withdraw.
#[test_only]
module lockstream_adapters::deepbook_adapter_tests {
    use deepbook::constants;
    use deepbook::pool::{Self, Pool};
    use deepbook::registry::{Self, Registry};
    use sui::clock::{Self, Clock};
    use sui::coin::{Self, Coin};
    use sui::deny_list::{Self, DenyList};
    use sui::sui::SUI;
    use sui::test_scenario::{Self as ts, Scenario};
    use sui::test_utils;
    use sui::token::{Token, TokenPolicy};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, KycRegistry, Requirement};
    use lockstream::offering::{Self, Offering};
    use lockstream::regulated_registry::{Self, RegulatedAssetRegistry};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream_adapters::deepbook_adapter::{Self as dba, DeepBookAdapter};
    use lockstream_adapters::db_asset::DB_ASSET;
    use lockstream_adapters::db_asset2::DB_ASSET2;
    use lockstream_adapters::flows;
    use lockstream_adapters::stakers::{Self, BalanceManagerStaker, StakerDirectory};

    /// Deployer = initial Issuer / KycAdmin / Guardian
    const ADMIN: address = @0xAD;
    /// KYC-verified user (market maker)
    const ALICE: address = @0xA1;
    /// KYC-verified user (taker)
    const BOB: address = @0xB2;
    /// Address with no KYC
    const NOKYC: address = @0x99;

    const HK: u16 = 344;
    const EXPIRES: u64 = 1_000_000_000;

    // DeepBook pool parameters (matching deepbook test constants; all must be powers of 10)
    const TICK_SIZE: u64 = 1000;
    const LOT_SIZE: u64 = 1000;
    const MIN_SIZE: u64 = 10000;
    /// 2.0 quote/base (float_scaling = 1e9)
    const PRICE: u64 = 2_000_000_000;

    /// A second adapter witness, never used by deepbook_adapter — drives the Q4
    /// cross-adapter binding rejection (8406) end-to-end through dba::deposit.
    public struct RogueAdapter has drop {}

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    /// tx1 (ADMIN): KycRegistry singleton + StakerDirectory singleton (test_only init)
    /// + RegulatedAssetRegistry singleton + create_asset; tx2 (@0x0): DenyList singleton;
    /// tx3 (ADMIN): register issuer + attest ALICE/BOB + record DB_ASSET in the
    /// RegulatedAssetRegistry (registration precedes authorize_adapter, ADR-016 §7.3).
    fun setup(
        s: &mut Scenario,
        clock: &Clock,
    ): (
        ComplianceRegistry<DB_ASSET>,
        RightsLedger<DB_ASSET>,
        KycRegistry,
        TokenPolicy<DB_ASSET>,
        RegulatedAssetRegistry,
    ) {
        kyc::init_for_testing(s.ctx());
        stakers::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<DB_ASSET>(),
            0,
            b"DBA",
            b"DeepBook Adapter Test Asset",
            b"phase 2 deepbook adapter test asset",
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

        let registry = s.take_shared<ComplianceRegistry<DB_ASSET>>();
        let ledger = s.take_shared<RightsLedger<DB_ASSET>>();
        let policy = s.take_shared<TokenPolicy<DB_ASSET>>();
        let mut regulated = s.take_shared<RegulatedAssetRegistry>();
        // Without this entry every flows gate would fail open for DB_ASSET (H-1 residue).
        regulated_registry::register_regulated_asset<DB_ASSET>(&mut regulated, &registry, s.ctx());
        (registry, ledger, kyc_reg, policy, regulated)
    }

    fun teardown(
        registry: ComplianceRegistry<DB_ASSET>,
        ledger: RightsLedger<DB_ASSET>,
        kyc_reg: KycRegistry,
        policy: TokenPolicy<DB_ASSET>,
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
        registry: &mut ComplianceRegistry<DB_ASSET>,
        ledger: &mut RightsLedger<DB_ASSET>,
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

    /// Platform-admin registers the DeepBookAdapter witness in the global official-adapter set
    /// (default-on for all regulated assets; prerequisite for the to_coin gate inside
    /// inflow_from_token under the new §3 authorization model).
    fun authorize_adapter(
        s: &mut Scenario,
        regulated: &mut RegulatedAssetRegistry,
        clock: &Clock,
    ) {
        s.next_tx(ADMIN);
        regulated_registry::register_official_adapter<DeepBookAdapter>(regulated, clock, s.ctx());
    }

    /// Bootstraps a DeepBook whitelisted pool (deepbook #[test_only] fixtures: test_registry +
    /// admin cap → create_pool_admin; whitelisted = zero fee rate, no DEEP price feed required).
    fun setup_pool<B, Q>(s: &mut Scenario): ID {
        s.next_tx(ADMIN);
        let registry_id = registry::test_registry(s.ctx());
        s.next_tx(ADMIN);
        let mut db_registry = s.take_shared_by_id<Registry>(registry_id);
        let admin_cap = registry::get_admin_cap_for_testing(s.ctx());
        let pool_id = pool::create_pool_admin<B, Q>(
            &mut db_registry,
            TICK_SIZE,
            LOT_SIZE,
            MIN_SIZE,
            true, // whitelisted_pool
            false, // stable_pool
            &admin_cap,
            s.ctx(),
        );
        ts::return_shared(db_registry);
        std::unit_test::destroy(admin_cap);
        pool_id
    }

    /// Creates a Staker (returns the Staker ID; the object itself lands only on the user, INV-16;
    /// registered via StakerDirectory dedup, unique per address).
    fun new_staker(
        s: &mut Scenario,
        registry: &ComplianceRegistry<DB_ASSET>,
        kyc_reg: &KycRegistry,
        clock: &Clock,
        user: address,
    ): ID {
        s.next_tx(user);
        let mut dir = s.take_shared<StakerDirectory>();
        let staker_id =
            dba::new_balance_manager<DB_ASSET>(&mut dir, registry, kyc_reg, clock, s.ctx());
        ts::return_shared(dir);
        staker_id
    }

    /// Regulated-leg deposit (PTB pair: dba::inflow_from_token → dba::deposit;
    /// ≡ old deposit_restricted, ADR-016 §5.3 migration map).
    fun deposit_token<T>(
        s: &mut Scenario,
        staker: &mut BalanceManagerStaker,
        policy: &TokenPolicy<T>,
        registry: &ComplianceRegistry<T>,
        regulated: &RegulatedAssetRegistry,
        ledger: &mut RightsLedger<T>,
        kyc_reg: &KycRegistry,
        clock: &Clock,
        token: Token<T>,
    ) {
        let flow =
            dba::inflow_from_token(token, policy, registry, regulated, ledger, kyc_reg, clock, s.ctx());
        dba::deposit(staker, kyc_reg, flow, clock, s.ctx());
    }

    // === Create BM Staker: lands only on sender (INV-16); inner BM is inspectable after wrap ===

    #[test]
    fun staker_lands_on_sender_only() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        let staker_id = new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        // Staker lands under ALICE, ID matches, inner BM balances are zero
        s.next_tx(ALICE);
        let staker = s.take_from_sender<BalanceManagerStaker>();
        assert!(object::id(&staker) == staker_id);
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 0);
        assert!(dba::manager_balance<SUI>(&staker) == 0);
        // BM is a distinct object (wrapped inside Staker, not shared)
        assert!(dba::manager_id(&staker) != staker_id);
        s.return_to_sender(staker);

        // INV-16: did not land on any other address
        s.next_tx(ADMIN);
        assert!(!s.has_most_recent_for_sender<BalanceManagerStaker>());

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Regulated-asset deposit/withdraw (unified): inflow_from_token → deposit /
    // withdraw → outflow_to_token; to_coin debit / from_coin credit, ledger reconciliation ===

    #[test]
    fun regulated_deposit_withdraw_roundtrip() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        // Deposit 400: ledger debited at envelope construction (Token domain 600),
        // Coin enters existence domain ③ (BM custody)
        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let mut tok = s.take_from_sender<Token<DB_ASSET>>();
        let part = tok.split(400, s.ctx());
        deposit_token(
            &mut s, &mut staker, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, part,
        );
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 400);
        assert!(rl::balance_of(&ledger, ALICE) == 600);
        assert!(rl::total_supply(&ledger) == 600);
        tok.keep(s.ctx());

        // Withdraw 150: Outflow unloaded via the from_coin gate → Token lands on
        // sender, ledger credited
        let out = dba::withdraw<DB_ASSET>(&mut staker, &regulated, &kyc_reg, 150, &clock, s.ctx());
        flows::outflow_to_token(out, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 250);
        assert!(rl::balance_of(&ledger, ALICE) == 750);
        assert!(rl::total_supply(&ledger) == 750);
        s.return_to_sender(staker);

        // Withdrawn Token lands on ALICE herself (INV-16)
        s.next_tx(ALICE);
        let tok_back = s.take_from_sender<Token<DB_ASSET>>();
        assert!(tok_back.value() == 150);
        s.return_to_sender(tok_back);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Open-asset deposit/withdraw (unified): inflow_from_coin → deposit /
    // withdraw → outflow_to_coin (not-registered assertions at both gates) ===

    #[test]
    fun open_deposit_withdraw_roundtrip() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let flow =
            flows::inflow_from_coin<SUI>(&regulated, coin::mint_for_testing<SUI>(500, s.ctx()));
        dba::deposit(&mut staker, &kyc_reg, flow, &clock, s.ctx());
        assert!(dba::manager_balance<SUI>(&staker) == 500);

        let out = dba::withdraw<SUI>(&mut staker, &regulated, &kyc_reg, 200, &clock, s.ctx());
        flows::outflow_to_coin(out, &regulated, s.ctx());
        assert!(dba::manager_balance<SUI>(&staker) == 300);
        s.return_to_sender(staker);

        // Withdrawn Coin<SUI> lands on ALICE herself (INV-16)
        s.next_tx(ALICE);
        let coin_back = s.take_from_sender<Coin<SUI>>();
        assert!(coin_back.value() == 200);
        s.return_to_sender(coin_back);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Q3 (ADR-016 §10, decided): freeze semantics narrowed to asset level — a user
    // frozen on DB_ASSET can still deposit/withdraw OPEN assets in their BM (the old
    // deposit_unrestricted<T, C> checked T's freeze table and rejected this with 8100;
    // order operations on a DB_ASSET pool remain blocked by the per-leg proof, 8405). ===

    #[test]
    fun q3_frozen_on_regulated_asset_can_move_open_funds() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        // Freeze ALICE on DB_ASSET after BM creation.
        s.next_tx(ADMIN);
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());

        // Open-asset funds remain movable (asset-level freeze, ADR-009 literal semantics).
        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let flow =
            flows::inflow_from_coin<SUI>(&regulated, coin::mint_for_testing<SUI>(500, s.ctx()));
        dba::deposit(&mut staker, &kyc_reg, flow, &clock, s.ctx());
        assert!(dba::manager_balance<SUI>(&staker) == 500);
        let out = dba::withdraw<SUI>(&mut staker, &regulated, &kyc_reg, 200, &clock, s.ctx());
        flows::outflow_to_coin(out, &regulated, s.ctx());
        assert!(dba::manager_balance<SUI>(&staker) == 300);
        s.return_to_sender(staker);

        s.next_tx(ALICE);
        let coin_back = s.take_from_sender<Coin<SUI>>();
        assert!(coin_back.value() == 200);
        s.return_to_sender(coin_back);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Limit order place/cancel (regulated base / open quote; funds stay in BM/pool
    // custody throughout; per-leg proofs constructed fresh for every operation) ===

    #[test]
    fun limit_order_place_and_cancel_base_regulated() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 100_000);
        let pool_id = setup_pool<DB_ASSET, SUI>(&mut s);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        deposit_token(
            &mut s, &mut staker, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, tok,
        );
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);

        // Sell order 50_000 base: open order locks the restricted Coin inside BM.
        // Proof pair: regulated base + open quote (proofs are per-operation, by value).
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        let order_id = dba::place_limit_order<DB_ASSET, SUI>(
            &mut staker,
            &mut db_pool,
            &kyc_reg,
            proof_base,
            proof_quote,
            1, // client_order_id
            constants::no_restriction(),
            constants::self_matching_allowed(),
            PRICE,
            50_000,
            false, // is_bid: sell restricted base
            true, // pay_with_deep (whitelisted pool fee rate is zero)
            constants::max_u64(),
            &clock,
            s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 50_000);

        // Cancel order: funds returned to BM custody (do not leave the Staker, no Coin produced)
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        dba::cancel_order<DB_ASSET, SUI>(
            &mut staker, &mut db_pool, &kyc_reg, proof_base, proof_quote, order_id, &clock,
            s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 100_000);

        ts::return_shared(db_pool);
        s.return_to_sender(staker);
        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Limit order place/cancel (open base / regulated quote) + settle-withdraw no-op ===

    #[test]
    fun limit_order_place_and_cancel_quote_regulated() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 100_000);
        let pool_id = setup_pool<SUI, DB_ASSET>(&mut s);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        deposit_token(
            &mut s, &mut staker, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, tok,
        );
        let mut db_pool = s.take_shared_by_id<Pool<SUI, DB_ASSET>>(pool_id);

        // Buy order 40_000 base (SUI) @ 2.0: locks restricted quote 80_000
        let proof_base = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        let proof_quote =
            flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let order_id = dba::place_limit_order<SUI, DB_ASSET>(
            &mut staker,
            &mut db_pool,
            &kyc_reg,
            proof_base,
            proof_quote,
            1,
            constants::no_restriction(),
            constants::self_matching_allowed(),
            PRICE,
            40_000,
            true, // is_bid: buy base using restricted quote
            true,
            constants::max_u64(),
            &clock,
            s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 20_000);

        let proof_base = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        let proof_quote =
            flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        dba::cancel_order<SUI, DB_ASSET>(
            &mut staker, &mut db_pool, &kyc_reg, proof_base, proof_quote, order_id, &clock,
            s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 100_000);

        // Settle-withdraw (no fill → no-op; any remainder returns to BM, no Coin produced)
        let proof_base = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        let proof_quote =
            flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        dba::withdraw_settled<SUI, DB_ASSET>(
            &mut staker, &mut db_pool, &kyc_reg, proof_base, proof_quote, &clock, s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 100_000);

        ts::return_shared(db_pool);
        s.return_to_sender(staker);
        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Market order fill → restricted-side proceeds stay in BM (existence domain ③) →
    // from_coin withdrawal via withdraw + outflow_to_token ===

    #[test]
    fun market_order_fill_then_regulated_withdraw() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 200_000);
        let pool_id = setup_pool<DB_ASSET, SUI>(&mut s);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);
        new_staker(&mut s, &registry, &kyc_reg, &clock, BOB);

        // ALICE (market maker): deposit 100_000 restricted base, place sell order 50_000 @ 2.0
        s.next_tx(ALICE);
        let mut alice_staker = s.take_from_sender<BalanceManagerStaker>();
        let mut tok = s.take_from_sender<Token<DB_ASSET>>();
        let part = tok.split(100_000, s.ctx());
        deposit_token(
            &mut s, &mut alice_staker, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, part,
        );
        tok.keep(s.ctx());
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        dba::place_limit_order<DB_ASSET, SUI>(
            &mut alice_staker,
            &mut db_pool,
            &kyc_reg,
            proof_base,
            proof_quote,
            1,
            constants::no_restriction(),
            constants::self_matching_allowed(),
            PRICE,
            50_000,
            false,
            true,
            constants::max_u64(),
            &clock,
            s.ctx(),
        );
        ts::return_shared(db_pool);
        s.return_to_sender(alice_staker);

        // BOB (taker): deposit SUI (open leg), market-buy 50_000 base → restricted
        // proceeds stay in BM
        s.next_tx(BOB);
        let mut bob_staker = s.take_from_sender<BalanceManagerStaker>();
        let flow = flows::inflow_from_coin<SUI>(
            &regulated,
            coin::mint_for_testing<SUI>(150_000, s.ctx()),
        );
        dba::deposit(&mut bob_staker, &kyc_reg, flow, &clock, s.ctx());
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        dba::place_market_order<DB_ASSET, SUI>(
            &mut bob_staker,
            &mut db_pool,
            &kyc_reg,
            proof_base,
            proof_quote,
            2,
            constants::self_matching_allowed(),
            50_000,
            true, // is_bid: buy restricted base
            true,
            &clock,
            s.ctx(),
        );
        // Taker immediate settlement: base +50_000 (existence domain ③), quote −100_000 (zero fee rate)
        assert!(dba::manager_balance<DB_ASSET>(&bob_staker) == 50_000);
        assert!(dba::manager_balance<SUI>(&bob_staker) == 50_000);

        // Restricted proceeds withdrawn via the from_coin gate: ledger credits BOB
        let out =
            dba::withdraw<DB_ASSET>(&mut bob_staker, &regulated, &kyc_reg, 50_000, &clock, s.ctx());
        flows::outflow_to_token(out, &policy, &registry, &mut ledger, &kyc_reg, &clock, s.ctx());
        assert!(dba::manager_balance<DB_ASSET>(&bob_staker) == 0);
        assert!(rl::balance_of(&ledger, BOB) == 50_000);
        // Supply conservation: ledger counts the Token domain only = 100_000 (ALICE's
        // undeposited portion) + 50_000 (BOB's withdrawal); remaining 50_000 is ALICE's
        // Coin inside BM (existence domain ③, no rights, ADR-006)
        assert!(rl::balance_of(&ledger, ALICE) == 100_000);
        assert!(rl::total_supply(&ledger) == 150_000);
        ts::return_shared(db_pool);
        s.return_to_sender(bob_staker);

        // BOB's withdrawn Token lands on himself (INV-16)
        s.next_tx(BOB);
        let bob_tok = s.take_from_sender<Token<DB_ASSET>>();
        assert!(bob_tok.value() == 50_000);
        s.return_to_sender(bob_tok);

        // ALICE: after settle-withdraw (quote proceeds pool → BM), withdraw the open Coin
        s.next_tx(ALICE);
        let mut alice_staker = s.take_from_sender<BalanceManagerStaker>();
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        dba::withdraw_settled<DB_ASSET, SUI>(
            &mut alice_staker, &mut db_pool, &kyc_reg, proof_base, proof_quote, &clock, s.ctx(),
        );
        assert!(dba::manager_balance<SUI>(&alice_staker) == 100_000);
        assert!(dba::manager_balance<DB_ASSET>(&alice_staker) == 50_000);
        let out =
            dba::withdraw<SUI>(&mut alice_staker, &regulated, &kyc_reg, 100_000, &clock, s.ctx());
        flows::outflow_to_coin(out, &regulated, s.ctx());
        ts::return_shared(db_pool);
        s.return_to_sender(alice_staker);

        s.next_tx(ALICE);
        let alice_coin = s.take_from_sender<Coin<SUI>>();
        assert!(alice_coin.value() == 100_000);
        s.return_to_sender(alice_coin);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Rejection path: no KYC (3002 EEntryNotFound, fail-closed) ===

    #[test, expected_failure(abort_code = 3002, location = lockstream::kyc)]
    fun no_kyc_caller_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);

        s.next_tx(NOKYC);
        let mut dir = s.take_shared<StakerDirectory>();
        let _ = dba::new_balance_manager<DB_ASSET>(&mut dir, &registry, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    // === One per address (StakerDirectory global registry): second creation for same address rejected (8001) ===

    #[test, expected_failure(
        abort_code = 8001,
        location = lockstream_adapters::stakers,
    )]
    fun second_bm_staker_same_address_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);

        let _ = new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);
        // Second creation for the same address: StakerDirectory dedup hit → abort 8001
        let _ = new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);
        abort 0
    }

    // === One per address: distinct addresses can each create one, directory view returns each correctly (positive case) ===

    #[test]
    fun distinct_addresses_each_create_one_bm_staker() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        let alice_staker_id = new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);
        let bob_staker_id = new_staker(&mut s, &registry, &kyc_reg, &clock, BOB);
        assert!(alice_staker_id != bob_staker_id);

        // Directory positive case: registration key = sender (INV-16 alignment), each maps to its own
        s.next_tx(ADMIN);
        let dir = s.take_shared<StakerDirectory>();
        assert!(
            stakers::balance_manager_staker_of(&dir, ALICE) == option::some(alice_staker_id),
        );
        assert!(
            stakers::balance_manager_staker_of(&dir, BOB) == option::some(bob_staker_id),
        );
        ts::return_shared(dir);

        // Object itself still lands on each respective owner (INV-16)
        s.next_tx(ALICE);
        let alice_staker = s.take_from_sender<BalanceManagerStaker>();
        assert!(object::id(&alice_staker) == alice_staker_id);
        s.return_to_sender(alice_staker);
        s.next_tx(BOB);
        let bob_staker = s.take_from_sender<BalanceManagerStaker>();
        assert!(object::id(&bob_staker) == bob_staker_id);
        s.return_to_sender(bob_staker);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Directory negative case: querying an address that never created a Staker returns none ===

    #[test]
    fun directory_view_none_for_address_without_staker() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);

        let _ = new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ADMIN);
        let dir = s.take_shared<StakerDirectory>();
        // ALICE is registered; BOB / NOKYC never created a Staker → none
        assert!(stakers::balance_manager_staker_of(&dir, ALICE).is_some());
        assert!(stakers::balance_manager_staker_of(&dir, BOB).is_none());
        assert!(stakers::balance_manager_staker_of(&dir, NOKYC).is_none());
        ts::return_shared(dir);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === Rejection path: frozen address creating a BM (8100; new_balance_manager keeps
    // the asset-bound entry check as-is, Q2) ===

    #[test, expected_failure(
        abort_code = 8100,
        location = lockstream_adapters::deepbook_adapter,
    )]
    fun frozen_caller_bm_creation_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);

        s.next_tx(ADMIN);
        cr::freeze_address(&mut registry, ALICE, &clock, s.ctx());

        let _ = new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);
        abort 0
    }

    // === Rejection path: witness not authorized (rules 5005; DeepBookAdapter not in the official
    // set and no per-asset override → gate fires inside inflow_from_token's verify_to_coin) ===

    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun unauthorized_witness_deposit_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, regulated) = setup(&mut s, &clock);
        // do not call authorize_adapter — DeepBookAdapter absent from official set → 5005
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        let _flow =
            dba::inflow_from_token(tok, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    // === Rejection path: deposit of locked balance (rules 5004; the to_coin lock check is
    // coupled inside inflow_from_token, preventing locked position escape via DeFi; lock
    // table written via full-real IPO claim flow) ===

    #[test, expected_failure(abort_code = 5004, location = lockstream::rules)]
    fun locked_balance_deposit_rejected() {
        let mut s = ts::begin(ADMIN);
        let mut clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        // Full-real IPO: offering with 100% locked until unlock_at = 500_000_000
        s.next_tx(ADMIN);
        offering::create_offering<DB_ASSET, SUI>(
            &registry,
            open_requirement(),
            0, // open_at
            1_000, // close_at
            100_000, // offered_amount
            1, // price
            1, // lot_size
            0, // min_per_identity
            1_000_000, // max_per_identity
            0, // soft_cap
            false, // allow_withdrawal
            0, // fee_bps
            vector[offering::new_tranche(500_000_000, 10_000)], // 100% locked
            &clock,
            s.ctx(),
        );

        // Subscribe → close → claim: mint 100_000 fully-locked Token to ALICE
        s.next_tx(ALICE);
        let mut off = s.take_shared<Offering<DB_ASSET, SUI>>();
        let dl = s.take_shared<DenyList>();
        offering::subscribe(
            &mut off,
            &registry,
            &kyc_reg,
            &dl,
            coin::mint_for_testing<SUI>(100_000, s.ctx()),
            &clock,
            s.ctx(),
        );
        clock.set_for_testing(1_000);
        offering::close(&mut off, &dl, &clock, s.ctx());
        offering::claim(&mut off, &mut registry, &mut ledger, &kyc_reg, &dl, &clock, s.ctx());
        ts::return_shared(dl);
        ts::return_shared(off);

        // Transferable balance = ledger balance − unlocked amount = 0 → envelope
        // construction of any amount rejected by rules
        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        assert!(tok.value() == 100_000);
        let _flow =
            dba::inflow_from_token(tok, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    // === Rejection path: zero-amount deposit/withdraw (8101) ===

    #[test, expected_failure(
        abort_code = 8101,
        location = lockstream_adapters::deepbook_adapter,
    )]
    fun zero_amount_deposit_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let flow =
            flows::inflow_from_coin<SUI>(&_regulated, coin::mint_for_testing<SUI>(0, s.ctx()));
        dba::deposit(&mut staker, &kyc_reg, flow, &clock, s.ctx());
        abort 0
    }

    #[test, expected_failure(
        abort_code = 8101,
        location = lockstream_adapters::deepbook_adapter,
    )]
    fun zero_amount_withdraw_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, _regulated) = setup(&mut s, &clock);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let _out = dba::withdraw<SUI>(&mut staker, &_regulated, &kyc_reg, 0, &clock, s.ctx());
        abort 0
    }

    // === Structural absorption of old 8102/8103 (ADR-016 §7.5): there is no
    // "unrestricted path" left — a registered regulated asset is rejected as a bare Coin
    // at the envelope gates themselves: inflow_from_coin → 8401, outflow_to_coin → 8402. ===

    /// ≡ old deposit_unrestricted_with_restricted_type_rejected (8102 → 8401):
    /// the regulated asset may only enter via inflow_from_token's to_coin gate.
    #[test, expected_failure(abort_code = 8401, location = lockstream_adapters::flows)]
    fun deposit_regulated_as_bare_coin_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (_registry, _ledger, _kyc_reg, _policy, regulated) = setup(&mut s, &clock);

        s.next_tx(ALICE);
        let _flow = flows::inflow_from_coin<DB_ASSET>(
            &regulated,
            coin::mint_for_testing<DB_ASSET>(100, s.ctx()),
        );
        abort 0
    }

    /// ≡ old withdraw_unrestricted_with_restricted_type_rejected (8102 → 8402):
    /// the regulated asset may only exit via outflow_to_token's from_coin gate.
    #[test, expected_failure(abort_code = 8402, location = lockstream_adapters::flows)]
    fun withdraw_regulated_to_bare_coin_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        authorize_adapter(&mut s, &mut regulated, &clock);
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        deposit_token(
            &mut s, &mut staker, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, tok,
        );
        // Attempt to unload the regulated withdrawal as a bare Coin → 8402.
        let out = dba::withdraw<DB_ASSET>(&mut staker, &regulated, &kyc_reg, 100, &clock, s.ctx());
        flows::outflow_to_coin(out, &regulated, s.ctx());
        abort 0
    }

    /// ≡ old deposit_unrestricted_with_regulated_counterparty_rejected (8103 → 8401):
    /// the counterparty leg DB_ASSET2 of a dual-regulated pool is itself registered;
    /// a bare Coin<DB_ASSET2> cannot enter — it must go through
    /// inflow_from_token<DB_ASSET2> (C's own gate).
    #[test, expected_failure(abort_code = 8401, location = lockstream_adapters::flows)]
    fun deposit_regulated_counterparty_as_bare_coin_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (_registry_t, _registry_c, _ledger_t, _ledger_c, _kyc_reg, _policy_t, _policy_c, regulated) =
            setup_tt(&mut s, &clock, true);

        s.next_tx(ALICE);
        let _flow = flows::inflow_from_coin<DB_ASSET2>(
            &regulated,
            coin::mint_for_testing<DB_ASSET2>(100, s.ctx()),
        );
        abort 0
    }

    /// ≡ old withdraw_unrestricted_with_regulated_counterparty_rejected (8103 → 8402):
    /// exiting DB_ASSET2 as a bare Coin is rejected at the unloader; it must go through
    /// outflow_to_token<DB_ASSET2> (C's own from_coin gate / ledger re-credit).
    #[test, expected_failure(abort_code = 8402, location = lockstream_adapters::flows)]
    fun withdraw_regulated_counterparty_to_bare_coin_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry_t, mut registry_c, _ledger_t, mut ledger_c, kyc_reg, _policy_t, policy_c, regulated) =
            setup_tt(&mut s, &clock, true);
        mint_c_to(&mut s, &mut registry_c, &mut ledger_c, &kyc_reg, &clock, ALICE, 1000);
        new_staker(&mut s, &registry_t, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let tok_c = s.take_from_sender<Token<DB_ASSET2>>();
        deposit_token(
            &mut s, &mut staker, &policy_c, &registry_c, &regulated, &mut ledger_c, &kyc_reg, &clock, tok_c,
        );
        let out = dba::withdraw<DB_ASSET2>(&mut staker, &regulated, &kyc_reg, 100, &clock, s.ctx());
        flows::outflow_to_coin(out, &regulated, s.ctx());
        abort 0
    }

    // === Q4 adapter binding: an Inflow constructed by a different adapter witness may
    // not be consumed by deepbook_adapter::deposit (8406 EInflowAdapterMismatch) ===

    #[test, expected_failure(abort_code = 8406, location = lockstream_adapters::flows)]
    fun deposit_inflow_from_other_adapter_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        // Platform-admin registers the rogue witness as an official adapter (so verify_to_coin
        // passes the authorization check and the test isolates the Q4 binding assertion in
        // consume_inflow — dba::deposit must still reject the cross-witness envelope).
        s.next_tx(ADMIN);
        regulated_registry::register_official_adapter<RogueAdapter>(&mut regulated, &clock, s.ctx());
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 1000);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        // Same-package test module can drive the package-internal witness-generic
        // constructor with a foreign witness; dba::deposit must reject the envelope.
        let flow = flows::inflow_from_token(
            RogueAdapter {},
            tok,
            &policy,
            &registry,
            &regulated,
            &mut ledger,
            &kyc_reg,
            &clock,
            s.ctx(),
        );
        dba::deposit(&mut staker, &kyc_reg, flow, &clock, s.ctx());
        abort 0
    }

    // === assert_legs coverage per order operation: swapped proofs (asset mismatch
    // against the generic type arguments) → 8403 before any pool interaction ===

    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun place_limit_order_proof_asset_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, regulated) = setup(&mut s, &clock);
        let pool_id = setup_pool<DB_ASSET, SUI>(&mut s);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        // Legs swapped: base expects DB_ASSET but gets the SUI proof.
        dba::place_limit_order<DB_ASSET, SUI>(
            &mut staker,
            &mut db_pool,
            &kyc_reg,
            proof_quote,
            proof_base,
            1,
            constants::no_restriction(),
            constants::self_matching_allowed(),
            PRICE,
            50_000,
            false,
            true,
            constants::max_u64(),
            &clock,
            s.ctx(),
        );
        abort 0
    }

    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun place_market_order_proof_asset_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, regulated) = setup(&mut s, &clock);
        let pool_id = setup_pool<DB_ASSET, SUI>(&mut s);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        dba::place_market_order<DB_ASSET, SUI>(
            &mut staker,
            &mut db_pool,
            &kyc_reg,
            proof_quote,
            proof_base,
            2,
            constants::self_matching_allowed(),
            50_000,
            true,
            true,
            &clock,
            s.ctx(),
        );
        abort 0
    }

    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun cancel_order_proof_asset_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, regulated) = setup(&mut s, &clock);
        let pool_id = setup_pool<DB_ASSET, SUI>(&mut s);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        dba::cancel_order<DB_ASSET, SUI>(
            &mut staker, &mut db_pool, &kyc_reg, proof_quote, proof_base, 0, &clock, s.ctx(),
        );
        abort 0
    }

    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun withdraw_settled_proof_asset_mismatch_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry, _ledger, kyc_reg, _policy, regulated) = setup(&mut s, &clock);
        let pool_id = setup_pool<DB_ASSET, SUI>(&mut s);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, SUI>>(pool_id);
        let proof_base = flows::prove_regulated_leg<DB_ASSET>(&registry, &kyc_reg, &clock, s.ctx());
        let proof_quote = flows::prove_open_leg<SUI>(&regulated, s.ctx());
        dba::withdraw_settled<DB_ASSET, SUI>(
            &mut staker, &mut db_pool, &kyc_reg, proof_quote, proof_base, &clock, s.ctx(),
        );
        abort 0
    }

    // === Dual-regulated pool fixture (DB_ASSET base + DB_ASSET2 quote, both legs
    // lockstream-gated securities; DeepBook pools are permissionless, so such a pool can
    // exist). Used by the H-A1 regression and the dual-gate positive path. ===

    /// Creates BOTH assets, attests ALICE/BOB on KYC, registers both assets in the
    /// RegulatedAssetRegistry, and (when `authorize`) Guardian-authorizes the
    /// DeepBookAdapter witness on both registries. Returns both registries + both
    /// ledgers + kyc + both policies + the regulated registry.
    fun setup_tt(
        s: &mut Scenario,
        clock: &Clock,
        authorize: bool,
    ): (
        ComplianceRegistry<DB_ASSET>,
        ComplianceRegistry<DB_ASSET2>,
        RightsLedger<DB_ASSET>,
        RightsLedger<DB_ASSET2>,
        KycRegistry,
        TokenPolicy<DB_ASSET>,
        TokenPolicy<DB_ASSET2>,
        RegulatedAssetRegistry,
    ) {
        kyc::init_for_testing(s.ctx());
        stakers::init_for_testing(s.ctx());
        regulated_registry::init_for_testing(s.ctx());
        issuance::create_asset(
            test_utils::create_one_time_witness<DB_ASSET>(),
            0,
            b"DBA",
            b"DeepBook Adapter Test Asset",
            b"phase 2 deepbook adapter test asset",
            b"https://example.com/icon.svg",
            cr::mode_native(),
            open_requirement(),
            s.ctx(),
        );
        issuance::create_asset(
            test_utils::create_one_time_witness<DB_ASSET2>(),
            0,
            b"DBA2",
            b"DeepBook Adapter Test Asset 2",
            b"phase 2 deepbook adapter dual-regulated quote asset",
            b"https://example.com/icon2.svg",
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

        let registry_t = s.take_shared<ComplianceRegistry<DB_ASSET>>();
        let registry_c = s.take_shared<ComplianceRegistry<DB_ASSET2>>();
        let ledger_t = s.take_shared<RightsLedger<DB_ASSET>>();
        let ledger_c = s.take_shared<RightsLedger<DB_ASSET2>>();
        let policy_t = s.take_shared<TokenPolicy<DB_ASSET>>();
        let policy_c = s.take_shared<TokenPolicy<DB_ASSET2>>();
        let mut regulated = s.take_shared<RegulatedAssetRegistry>();
        // Both legs registered (ADR-016 §7.3: registration precedes authorize_adapter).
        regulated_registry::register_regulated_asset<DB_ASSET>(
            &mut regulated,
            &registry_t,
            s.ctx(),
        );
        regulated_registry::register_regulated_asset<DB_ASSET2>(
            &mut regulated,
            &registry_c,
            s.ctx(),
        );
        // When `authorize`, platform-admin registers DeepBookAdapter in the global official set
        // (default-on for both regulated legs; replaces per-asset cr::authorize_adapter calls).
        if (authorize) {
            regulated_registry::register_official_adapter<DeepBookAdapter>(&mut regulated, clock, s.ctx());
        };
        (registry_t, registry_c, ledger_t, ledger_c, kyc_reg, policy_t, policy_c, regulated)
    }

    fun teardown_tt(
        registry_t: ComplianceRegistry<DB_ASSET>,
        registry_c: ComplianceRegistry<DB_ASSET2>,
        ledger_t: RightsLedger<DB_ASSET>,
        ledger_c: RightsLedger<DB_ASSET2>,
        kyc_reg: KycRegistry,
        policy_t: TokenPolicy<DB_ASSET>,
        policy_c: TokenPolicy<DB_ASSET2>,
        regulated: RegulatedAssetRegistry,
    ) {
        ts::return_shared(registry_t);
        ts::return_shared(registry_c);
        ts::return_shared(ledger_t);
        ts::return_shared(ledger_c);
        ts::return_shared(kyc_reg);
        ts::return_shared(policy_t);
        ts::return_shared(policy_c);
        ts::return_shared(regulated);
    }

    /// Issuer mints DB_ASSET2 (the quote leg) to a KYC-verified user.
    fun mint_c_to(
        s: &mut Scenario,
        registry: &mut ComplianceRegistry<DB_ASSET2>,
        ledger: &mut RightsLedger<DB_ASSET2>,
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

    // === Positive: dual-regulated pool, caller clean on BOTH legs → place + cancel +
    // settle succeed via the unified entries (≡ old `_tt` shells; ADR §8 matrix cell) ===

    #[test]
    fun tt_limit_order_place_and_cancel_double_gate() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry_t, mut registry_c, ledger_t, mut ledger_c, kyc_reg, policy_t, policy_c, regulated) =
            setup_tt(&mut s, &clock, true);
        // Mint the regulated quote leg (DB_ASSET2) to ALICE and deposit it into her BM so
        // a buy order can lock regulated quote funds.
        mint_c_to(&mut s, &mut registry_c, &mut ledger_c, &kyc_reg, &clock, ALICE, 100_000);
        let pool_id = setup_pool<DB_ASSET, DB_ASSET2>(&mut s);
        new_staker(&mut s, &registry_t, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let tok_c = s.take_from_sender<Token<DB_ASSET2>>();
        // Deposit the regulated quote through its OWN gate (DB_ASSET2 registry/ledger).
        deposit_token(
            &mut s, &mut staker, &policy_c, &registry_c, &regulated, &mut ledger_c, &kyc_reg, &clock, tok_c,
        );
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, DB_ASSET2>>(pool_id);

        // Buy order 40_000 base @ 2.0: locks 80_000 regulated quote. Both legs must show
        // a regulated proof (clean on both → succeeds).
        let proof_base =
            flows::prove_regulated_leg<DB_ASSET>(&registry_t, &kyc_reg, &clock, s.ctx());
        let proof_quote =
            flows::prove_regulated_leg<DB_ASSET2>(&registry_c, &kyc_reg, &clock, s.ctx());
        let order_id = dba::place_limit_order<DB_ASSET, DB_ASSET2>(
            &mut staker,
            &mut db_pool,
            &kyc_reg,
            proof_base,
            proof_quote,
            1,
            constants::no_restriction(),
            constants::self_matching_allowed(),
            PRICE,
            40_000,
            true, // is_bid: buy base using regulated quote
            true, // pay_with_deep (whitelisted pool fee rate is zero)
            constants::max_u64(),
            &clock,
            s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET2>(&staker) == 20_000);

        let proof_base =
            flows::prove_regulated_leg<DB_ASSET>(&registry_t, &kyc_reg, &clock, s.ctx());
        let proof_quote =
            flows::prove_regulated_leg<DB_ASSET2>(&registry_c, &kyc_reg, &clock, s.ctx());
        dba::cancel_order<DB_ASSET, DB_ASSET2>(
            &mut staker, &mut db_pool, &kyc_reg, proof_base, proof_quote, order_id, &clock,
            s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET2>(&staker) == 100_000);

        // Settle-withdraw (no fill → no-op) through the dual proof gate.
        let proof_base =
            flows::prove_regulated_leg<DB_ASSET>(&registry_t, &kyc_reg, &clock, s.ctx());
        let proof_quote =
            flows::prove_regulated_leg<DB_ASSET2>(&registry_c, &kyc_reg, &clock, s.ctx());
        dba::withdraw_settled<DB_ASSET, DB_ASSET2>(
            &mut staker, &mut db_pool, &kyc_reg, proof_base, proof_quote, &clock, s.ctx(),
        );
        assert!(dba::manager_balance<DB_ASSET2>(&staker) == 100_000);

        ts::return_shared(db_pool);
        s.return_to_sender(staker);
        teardown_tt(registry_t, registry_c, ledger_t, ledger_c, kyc_reg, policy_t, policy_c, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    // === H-A1 regression (ADR-016 §6 / sketch §C scenario 3): dual-regulated pool,
    // user frozen on the quote leg (DB_ASSET2) only. Old world: place_limit_order_tc<X, Y>
    // showing only X's registry silently passed (no mechanism forced the `_tt` shell).
    // New world: BOTH construction routes for the Y proof are closed, and a Y proof
    // cannot be faked with an X proof — the order function is unreachable. ===

    /// Bypass attempt A (play by the rules: show a regulated proof for Y) →
    /// prove_regulated_leg<DB_ASSET2> hits the freeze table → 8405 EProverFrozen
    /// (≡ the old `_tt` shell's 8100 ECallerFrozen, now unskippable).
    #[test, expected_failure(abort_code = 8405, location = lockstream_adapters::flows)]
    fun ha1_frozen_on_quote_regulated_proof_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry_t, mut registry_c, _ledger_t, _ledger_c, kyc_reg, _policy_t, _policy_c, _regulated) =
            setup_tt(&mut s, &clock, true);

        // Freeze ALICE on the quote-side registry only (she is clean on the base).
        s.next_tx(ADMIN);
        cr::freeze_address(&mut registry_c, ALICE, &clock, s.ctx());

        s.next_tx(ALICE);
        let _proof_base =
            flows::prove_regulated_leg<DB_ASSET>(&registry_t, &kyc_reg, &clock, s.ctx());
        // Quote-leg eligibility cannot be skipped: frozen → 8405;
        // place_limit_order<DB_ASSET, DB_ASSET2> is unreachable.
        let _proof_quote =
            flows::prove_regulated_leg<DB_ASSET2>(&registry_c, &kyc_reg, &clock, s.ctx());
        abort 0
    }

    /// Bypass attempt B (claim Y is an open leg — the old world's H-A1 winning path) →
    /// prove_open_leg<DB_ASSET2> hits the RegulatedAssetRegistry → 8400
    /// ELegAssetRegulated. The old equivalent ("call the _tc shell showing only X")
    /// silently passed; this is the fix point.
    #[test, expected_failure(abort_code = 8400, location = lockstream_adapters::flows)]
    fun ha1_frozen_on_quote_open_proof_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry_t, mut registry_c, _ledger_t, _ledger_c, kyc_reg, _policy_t, _policy_c, regulated) =
            setup_tt(&mut s, &clock, true);

        s.next_tx(ADMIN);
        cr::freeze_address(&mut registry_c, ALICE, &clock, s.ctx());

        s.next_tx(ALICE);
        let _proof_base =
            flows::prove_regulated_leg<DB_ASSET>(&registry_t, &kyc_reg, &clock, s.ctx());
        // DB_ASSET2 is registered: the open-leg constructor refuses → 8400;
        // place_limit_order<DB_ASSET, DB_ASSET2> is unreachable.
        let _proof_quote = flows::prove_open_leg<DB_ASSET2>(&regulated, s.ctx());
        abort 0
    }

    /// Bypass attempt C (feed the same base proof to both legs): two
    /// prove_regulated_leg<DB_ASSET> calls both pass, but place_limit_order's first-line
    /// assert_legs matches the quote proof against the generic argument DB_ASSET2 →
    /// 8403 ELegAssetMismatch.
    #[test, expected_failure(abort_code = 8403, location = lockstream_adapters::flows)]
    fun ha1_same_proof_both_legs_rejected() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (registry_t, mut registry_c, _ledger_t, _ledger_c, kyc_reg, _policy_t, _policy_c, _regulated) =
            setup_tt(&mut s, &clock, true);
        let pool_id = setup_pool<DB_ASSET, DB_ASSET2>(&mut s);
        new_staker(&mut s, &registry_t, &kyc_reg, &clock, ALICE);

        s.next_tx(ADMIN);
        cr::freeze_address(&mut registry_c, ALICE, &clock, s.ctx());

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let mut db_pool = s.take_shared_by_id<Pool<DB_ASSET, DB_ASSET2>>(pool_id);
        // The quote-frozen user can mint base proofs at will — they do not cover the
        // quote leg.
        let proof_1 = flows::prove_regulated_leg<DB_ASSET>(&registry_t, &kyc_reg, &clock, s.ctx());
        let proof_2 = flows::prove_regulated_leg<DB_ASSET>(&registry_t, &kyc_reg, &clock, s.ctx());
        dba::place_limit_order<DB_ASSET, DB_ASSET2>(
            &mut staker,
            &mut db_pool,
            &kyc_reg,
            proof_1,
            proof_2,
            1,
            constants::no_restriction(),
            constants::self_matching_allowed(),
            PRICE,
            40_000,
            true,
            true,
            constants::max_u64(),
            &clock,
            s.ctx(),
        );
        abort 0
    }

    // === §3 new-model tests: official-adapter default-on / per-asset deny override ===

    /// Default-on: registering DeepBookAdapter as official (no per-asset override) →
    /// inflow_from_token succeeds for DB_ASSET (positive path, §3 authorization model).
    #[test]
    fun official_adapter_default_on_inflow_succeeds() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        // Register official: no per-asset override, default-on for all regulated assets.
        s.next_tx(ADMIN);
        regulated_registry::register_official_adapter<DeepBookAdapter>(&mut regulated, &clock, s.ctx());
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 500);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let mut staker = s.take_from_sender<BalanceManagerStaker>();
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        let flow =
            dba::inflow_from_token(tok, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        dba::deposit(&mut staker, &kyc_reg, flow, &clock, s.ctx());
        assert!(dba::manager_balance<DB_ASSET>(&staker) == 500);
        assert!(rl::balance_of(&ledger, ALICE) == 0);
        s.return_to_sender(staker);

        teardown(registry, ledger, kyc_reg, policy, regulated);
        clock.destroy_for_testing();
        s.end();
    }

    /// Per-asset deny_adapter overrides official → inflow aborts 5005
    /// (Guardian opts DB_ASSET out of the global default; §3 override semantics).
    #[test, expected_failure(abort_code = 5005, location = lockstream::rules)]
    fun deny_adapter_override_blocks_official_inflow() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        let (mut registry, mut ledger, kyc_reg, policy, mut regulated) = setup(&mut s, &clock);
        // Register official globally, then deny for this specific asset via override.
        s.next_tx(ADMIN);
        regulated_registry::register_official_adapter<DeepBookAdapter>(&mut regulated, &clock, s.ctx());
        cr::deny_adapter<DB_ASSET, DeepBookAdapter>(&mut registry, &clock, s.ctx());
        mint_to(&mut s, &mut registry, &mut ledger, &kyc_reg, &clock, ALICE, 500);
        new_staker(&mut s, &registry, &kyc_reg, &clock, ALICE);

        s.next_tx(ALICE);
        let tok = s.take_from_sender<Token<DB_ASSET>>();
        // deny_adapter override wins → 5005 EAdapterNotAuthorized
        let _flow =
            dba::inflow_from_token(tok, &policy, &registry, &regulated, &mut ledger, &kyc_reg, &clock, s.ctx());
        abort 0
    }
}
