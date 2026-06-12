/// Unit tests for rights_ledger (§6 / §8.1 / §11.3 INV-1/INV-2/INV-3/INV-11).
/// Cross-module paths (dividend/compliance_registry) remain abort stubs; all tests
/// are driven directly through rights_ledger's public(package) / #[test_only] interface.
#[test_only]
module lockstream::rights_ledger_tests;

use sui::balance;
use sui::tx_context;
use lockstream::rights_ledger::{Self, RightsLedger};

/// Restricted-asset marker type (phantom T)
public struct TST has drop {}

/// Dividend asset R (two types used for multi-asset coexistence tests)
public struct USD has drop {}
public struct EUR has drop {}

/// DIV-M1 distinct marker types for the MAX_DIVIDEND_ASSETS register-cap test
/// (16 fill the cap; the 17th register must abort with EDividendAssetCapExceeded).
public struct R00 has drop {}
public struct R01 has drop {}
public struct R02 has drop {}
public struct R03 has drop {}
public struct R04 has drop {}
public struct R05 has drop {}
public struct R06 has drop {}
public struct R07 has drop {}
public struct R08 has drop {}
public struct R09 has drop {}
public struct R10 has drop {}
public struct R11 has drop {}
public struct R12 has drop {}
public struct R13 has drop {}
public struct R14 has drop {}
public struct R15 has drop {}
public struct R16 has drop {}

const A: address = @0xA1;
const B: address = @0xB2;
const C: address = @0xC3;
const D: address = @0xD4;

const SCALE: u128 = 1_000_000_000_000;

// === Helpers ===

fun new_ledger(): RightsLedger<TST> {
    let mut ctx = tx_context::dummy();
    rights_ledger::new_for_testing<TST>(&mut ctx)
}

fun distribute<R>(ledger: &mut RightsLedger<TST>, amount: u64): u128 {
    if (!rights_ledger::is_dividend_asset_registered<TST, R>(ledger)) {
        rights_ledger::register_dividend_asset<TST, R>(ledger);
    };
    rights_ledger::add_distribution<TST, R>(ledger, balance::create_for_testing(amount))
}

/// Claim and return the actual amount received
fun claim<R>(ledger: &mut RightsLedger<TST>, addr: address): u64 {
    let out = rights_ledger::withdraw_pending<TST, R>(ledger, addr);
    out.destroy_for_testing()
}

// === Basics: credit / debit / move_balance / views ===

#[test]
fun test_credit_debit_move_and_views() {
    let mut ledger = new_ledger();
    assert!(rights_ledger::total_supply(&ledger) == 0);
    assert!(rights_ledger::balance_of(&ledger, A) == 0);
    assert!(rights_ledger::retired(&ledger) == 0);
    assert!(rights_ledger::scale() == SCALE);

    rights_ledger::credit(&mut ledger, A, 1000);
    assert!(rights_ledger::balance_of(&ledger, A) == 1000);
    assert!(rights_ledger::total_supply(&ledger) == 1000);

    rights_ledger::debit(&mut ledger, A, 300);
    assert!(rights_ledger::balance_of(&ledger, A) == 700);
    assert!(rights_ledger::total_supply(&ledger) == 700);

    rights_ledger::move_balance(&mut ledger, A, B, 200);
    assert!(rights_ledger::balance_of(&ledger, A) == 500);
    assert!(rights_ledger::balance_of(&ledger, B) == 200);
    // A balance transfer does not change total supply (INV-1 invariant)
    assert!(rights_ledger::total_supply(&ledger) == 700);

    rights_ledger::destroy_for_testing(ledger);
}

#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EInsufficientBalance)]
fun test_debit_insufficient_aborts() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    rights_ledger::debit(&mut ledger, A, 101);
    abort 0
}

#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EInsufficientBalance)]
fun test_move_from_unknown_address_aborts() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    rights_ledger::move_balance(&mut ledger, B, A, 1);
    abort 0
}

// === §8.1 accumulator index: single address, multiple distribution rounds (hand-calculated reference) ===

#[test]
fun test_single_address_multi_round_index() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);

    // Round 1: 50 / 100 shares → acc = 50 × 1e12 / 100 = 5e11
    let acc1 = distribute<USD>(&mut ledger, 50);
    assert!(acc1 == 50 * SCALE / 100);
    assert!(rights_ledger::acc_per_share<TST, USD>(&ledger) == acc1);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 50);

    // Round 2: 30 / 100 shares → acc += 3e11
    let acc2 = distribute<USD>(&mut ledger, 30);
    assert!(acc2 == acc1 + 30 * SCALE / 100);
    // INV-3: accumulator index is monotonically non-decreasing
    assert!(acc2 > acc1);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 80);

    // Claim both rounds in a single call
    assert!(claim<USD>(&mut ledger, A) == 80);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 0);
    // claim is idempotent: a second claim returns 0
    assert!(claim<USD>(&mut ledger, A) == 0);
    assert!(rights_ledger::escrow_value<TST, USD>(&ledger) == 0);

    rights_ledger::destroy_for_testing(ledger);
}

// === §8.1 accumulator index: multiple addresses, multiple distribution rounds (hand-calculated reference) ===

#[test]
fun test_multi_address_multi_round_index() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    rights_ledger::credit(&mut ledger, B, 300);

    // Round 1: 100 / 400 shares → A receives 25, B receives 75
    distribute<USD>(&mut ledger, 100);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 25);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, B) == 75);

    // Transfer 100 from B to A (both sides settled before transfer): A=200, B=200
    rights_ledger::move_balance(&mut ledger, B, A, 100);

    // Round 2: 200 / 400 shares → 0.5 per share: A += 100, B += 100
    distribute<USD>(&mut ledger, 200);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 25 + 100);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, B) == 75 + 100);

    assert!(claim<USD>(&mut ledger, A) == 125);
    assert!(claim<USD>(&mut ledger, B) == 175);
    assert!(rights_ledger::escrow_value<TST, USD>(&ledger) == 0);

    rights_ledger::destroy_for_testing(ledger);
}

// === §11.2 settle-before-transfer correctness: distribute after A→B transfer; pending balances must not cross-contaminate ===

#[test]
fun test_settle_before_transfer_no_crosstalk() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);

    // Round 1: A holds the full supply of 100
    distribute<USD>(&mut ledger, 100);

    // Transfer A's full balance to B (A's 100 is locked as pending based on pre-transfer balance)
    rights_ledger::move_balance(&mut ledger, A, B, 100);

    // Round 2: B holds all 100; A has balance 0 and must not accrue from the new index increment
    distribute<USD>(&mut ledger, 100);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 100);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, B) == 100);
    assert!(claim<USD>(&mut ledger, A) == 100);
    assert!(claim<USD>(&mut ledger, B) == 100);

    rights_ledger::destroy_for_testing(ledger);
}

// === Multiple dividend assets R coexisting (TypeName-keyed + settle_all full-asset hook) ===

#[test]
fun test_multiple_dividend_assets() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);

    distribute<USD>(&mut ledger, 50);
    distribute<EUR>(&mut ledger, 70);

    // Ledger write triggers settle_all: accruals for both assets must be frozen simultaneously at the old balance (100)
    rights_ledger::credit(&mut ledger, A, 100); // A = 200

    // USD Round 2: 200 / 200 shares → A += 200
    distribute<USD>(&mut ledger, 200);

    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 50 + 200);
    assert!(rights_ledger::claimable_of<TST, EUR>(&ledger, A) == 70);
    assert!(claim<USD>(&mut ledger, A) == 250);
    assert!(claim<EUR>(&mut ledger, A) == 70);
    // Each asset's dividend escrow clears independently to zero
    assert!(rights_ledger::escrow_value<TST, USD>(&ledger) == 0);
    assert!(rights_ledger::escrow_value<TST, EUR>(&ledger) == 0);

    rights_ledger::destroy_for_testing(ledger);
}

// === Zero-balance address ===

#[test]
fun test_zero_balance_address() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    distribute<USD>(&mut ledger, 100);

    // B has never been registered: settle/claim/view operations are all safe and return 0
    rights_ledger::settle<TST, USD>(&mut ledger, B);
    rights_ledger::settle_all(&mut ledger, B);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, B) == 0);
    assert!(claim<USD>(&mut ledger, B) == 0);

    // B is registered between two rounds: it only accrues from the index increment after registration
    rights_ledger::credit(&mut ledger, B, 100);
    distribute<USD>(&mut ledger, 100); // 100 / 200 shares → 50 each
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 150);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, B) == 50);

    rights_ledger::destroy_for_testing(ledger);
}

// === distribute aborts when denominator is zero (§11.2 fail loud) ===

#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EZeroTotalSupply)]
fun test_distribute_zero_supply_aborts() {
    let mut ledger = new_ledger();
    rights_ledger::register_dividend_asset<TST, USD>(&mut ledger);
    let acc = rights_ledger::add_distribution<TST, USD>(
        &mut ledger,
        balance::create_for_testing(100),
    );
    let _ = acc;
    abort 0
}

#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EDividendAssetAlreadyRegistered)]
fun test_register_duplicate_aborts() {
    let mut ledger = new_ledger();
    rights_ledger::register_dividend_asset<TST, USD>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, USD>(&mut ledger);
    abort 0
}

#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EDividendAssetNotRegistered)]
fun test_unregistered_asset_view_aborts() {
    let ledger = new_ledger();
    let acc = rights_ledger::acc_per_share<TST, USD>(&ledger);
    let _ = acc;
    abort 0
}

#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EDividendAssetNotRegistered)]
fun test_unregistered_asset_distribute_aborts() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    let acc = rights_ledger::add_distribution<TST, USD>(
        &mut ledger,
        balance::create_for_testing(100),
    );
    let _ = acc;
    abort 0
}

#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EEscrowInsufficient)]
fun test_withdraw_escrow_over_balance_aborts() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    distribute<USD>(&mut ledger, 100);
    let out = rights_ledger::withdraw_escrow<TST, USD>(&mut ledger, 101);
    let _ = out.destroy_for_testing();
    abort 0
}

// === ADR-009 / INV-11: nullify / reissue with pending migration ===

#[test]
fun test_nullify_reissue_pending_migration() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    rights_ledger::credit(&mut ledger, B, 100);
    distribute<USD>(&mut ledger, 100); // A and B receive 50 each
    distribute<EUR>(&mut ledger, 40); // A and B receive 20 each

    // Nullify and reissue: A → C (call sequence for compliance_registry::force_reissue)
    let nullified = rights_ledger::nullify(&mut ledger, A);
    assert!(nullified == 100);
    rights_ledger::move_all_pending(&mut ledger, A, C);
    rights_ledger::reissue(&mut ledger, C, nullified);

    // INV-11: nullified amount equals reissued amount; INV-1 invariant holds
    assert!(rights_ledger::balance_of(&ledger, A) == 0);
    assert!(rights_ledger::balance_of(&ledger, C) == 100);
    assert!(rights_ledger::total_supply(&ledger) == 200);
    assert!(rights_ledger::retired(&ledger) == 100);

    // All pending amounts (across all dividend assets) migrate in full; old address is zeroed
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 0);
    assert!(rights_ledger::claimable_of<TST, EUR>(&ledger, A) == 0);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, C) == 50);
    assert!(rights_ledger::claimable_of<TST, EUR>(&ledger, C) == 20);

    // Distribution after reissue: C accrues at its new balance; A receives nothing
    distribute<USD>(&mut ledger, 200); // C and B receive 100 each
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, C) == 150);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, B) == 150);
    assert!(rights_ledger::claimable_of<TST, USD>(&ledger, A) == 0);

    assert!(claim<USD>(&mut ledger, C) == 150);
    assert!(claim<EUR>(&mut ledger, C) == 20);
    assert!(claim<USD>(&mut ledger, B) == 150);
    assert!(claim<EUR>(&mut ledger, B) == 20);

    rights_ledger::destroy_for_testing(ledger);
}

#[test]
fun test_nullify_zero_balance_returns_zero() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    assert!(rights_ledger::nullify(&mut ledger, B) == 0);
    assert!(rights_ledger::retired(&ledger) == 0);
    assert!(rights_ledger::total_supply(&ledger) == 100);
    rights_ledger::destroy_for_testing(ledger);
}

// === INV-2: division-truncation dust is retained in dividend escrow and cannot be withdrawn ===

#[test]
fun test_dust_retained_in_escrow() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 1);
    rights_ledger::credit(&mut ledger, B, 1);
    rights_ledger::credit(&mut ledger, C, 1);

    // 100 / 3 shares: acc = 33333333333333 (truncated), each holder receives 33, dust = 1
    distribute<USD>(&mut ledger, 100);
    assert!(claim<USD>(&mut ledger, A) == 33);
    assert!(claim<USD>(&mut ledger, B) == 33);
    assert!(claim<USD>(&mut ledger, C) == 33);
    assert!(rights_ledger::escrow_value<TST, USD>(&ledger) == 1);

    // Dust rolls into the next distribution: escrow = 1 (dust) + 99 new distribution
    distribute<USD>(&mut ledger, 99); // 99 / 3 → 33 each, no new dust
    assert!(rights_ledger::escrow_value<TST, USD>(&ledger) == 100);
    assert!(claim<USD>(&mut ledger, A) == 33);
    assert!(claim<USD>(&mut ledger, B) == 33);
    assert!(claim<USD>(&mut ledger, C) == 33);
    // Original dust remains in escrow, unclaimed by any holder
    assert!(rights_ledger::escrow_value<TST, USD>(&ledger) == 1);

    rights_ledger::destroy_for_testing(ledger);
}

// === §11.2 pathological parameters: u256 intermediate prevents overflow when balance × Δacc exceeds u128 ===

#[test]
fun test_extreme_index_no_overflow() {
    let mut ledger = new_ledger();
    // Extremely small total supply absorbs an enormous distribution → accumulator index becomes very large
    rights_ledger::credit(&mut ledger, A, 1);
    let huge = 1_000_000_000_000_000_000; // 1e18
    distribute<USD>(&mut ledger, huge); // acc = 1e18 × 1e12 = 1e30
    // Increase the balance so that the literal product balance × Δacc exceeds u128 magnitude without abort
    rights_ledger::credit(&mut ledger, A, 999_999_999); // settle first (bal=1 → pending=1e18)
    distribute<USD>(&mut ledger, huge); // acc += 1e18 × 1e12 / 1e9 = 1e21 (exact, no dust)
    // Settlement multiply bal(1e9) × Δacc(1e21) = 1e30, far above u64, approaching u128 magnitude;
    // the u256 intermediate-value path must not abort and must produce an exact result
    assert!(claim<USD>(&mut ledger, A) == huge + huge);
    assert!(rights_ledger::escrow_value<TST, USD>(&ledger) == 0);
    rights_ledger::destroy_for_testing(ledger);
}

// === INV-1 / INV-2 / INV-3: conservation under a random operation sequence (property test) ===

#[test]
fun test_random_ops_conservation() {
    let mut ledger = new_ledger();
    rights_ledger::register_dividend_asset<TST, USD>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, EUR>(&mut ledger);

    let addrs = vector[A, B, C, D];
    let mut seed: u64 = 42;
    let mut expected_retired: u64 = 0;
    let mut distributed_usd: u64 = 0;
    let mut distributed_eur: u64 = 0;
    let mut claimed_usd: u64 = 0;
    let mut claimed_eur: u64 = 0;
    let mut prev_acc_usd: u128 = 0;

    let mut step = 0u64;
    while (step < 300) {
        seed = next(seed);
        let op = seed % 7;
        seed = next(seed);
        let ai = ((seed % 4) as u64);
        let addr = addrs[ai];
        seed = next(seed);
        let amount = seed % 1000 + 1;

        if (op == 0) {
            // credit
            rights_ledger::credit(&mut ledger, addr, amount);
        } else if (op == 1) {
            // debit (amount clamped to current balance)
            let bal = rights_ledger::balance_of(&ledger, addr);
            if (bal > 0) {
                rights_ledger::debit(&mut ledger, addr, amount % bal + 1);
            };
        } else if (op == 2) {
            // move_balance
            seed = next(seed);
            let to = addrs[((seed % 4) as u64)];
            let bal = rights_ledger::balance_of(&ledger, addr);
            if (bal > 0 && to != addr) {
                rights_ledger::move_balance(&mut ledger, addr, to, amount % bal + 1);
            };
        } else if (op == 3) {
            // distribute USD
            if (rights_ledger::total_supply(&ledger) > 0) {
                let acc = distribute<USD>(&mut ledger, amount);
                // INV-3: accumulator index is monotonically non-decreasing
                assert!(acc >= prev_acc_usd);
                prev_acc_usd = acc;
                distributed_usd = distributed_usd + amount;
            };
        } else if (op == 4) {
            // distribute EUR
            if (rights_ledger::total_supply(&ledger) > 0) {
                distribute<EUR>(&mut ledger, amount);
                distributed_eur = distributed_eur + amount;
            };
        } else if (op == 5) {
            // claim (random dividend asset)
            if (seed % 2 == 0) {
                claimed_usd = claimed_usd + claim<USD>(&mut ledger, addr);
            } else {
                claimed_eur = claimed_eur + claim<EUR>(&mut ledger, addr);
            };
        } else {
            // nullify + move_all_pending + reissue (ADR-009 call sequence)
            seed = next(seed);
            let to = addrs[((seed % 4) as u64)];
            if (to != addr) {
                let nullified = rights_ledger::nullify(&mut ledger, addr);
                rights_ledger::move_all_pending(&mut ledger, addr, to);
                rights_ledger::reissue(&mut ledger, to, nullified);
                expected_retired = expected_retired + nullified;
            };
        };

        // INV-1 (ledger-side): total_supply = sum of active balances; retired only increases
        let mut sum_bal = 0;
        let mut j = 0;
        while (j < 4) {
            sum_bal = sum_bal + rights_ledger::balance_of(&ledger, addrs[j]);
            j = j + 1;
        };
        assert!(rights_ledger::total_supply(&ledger) == sum_bal);
        assert!(rights_ledger::retired(&ledger) == expected_retired);

        // INV-2: escrow = cumulative distributed − cumulative claimed (exact conservation);
        // also escrow ≥ sum of (pending + unsettled accruals)
        let escrow_usd = rights_ledger::escrow_value<TST, USD>(&ledger);
        let escrow_eur = rights_ledger::escrow_value<TST, EUR>(&ledger);
        assert!(escrow_usd == distributed_usd - claimed_usd);
        assert!(escrow_eur == distributed_eur - claimed_eur);
        let mut owed_usd = 0;
        let mut owed_eur = 0;
        let mut k = 0;
        while (k < 4) {
            owed_usd = owed_usd + rights_ledger::claimable_of<TST, USD>(&ledger, addrs[k]);
            owed_eur = owed_eur + rights_ledger::claimable_of<TST, EUR>(&ledger, addrs[k]);
            k = k + 1;
        };
        assert!(escrow_usd >= owed_usd);
        assert!(escrow_eur >= owed_eur);

        step = step + 1;
    };

    // Cleanup: after all holders claim, escrow holds only dust (≤ accumulated truncation across all rounds, necessarily < distribution rounds × holder count)
    let mut k = 0;
    while (k < 4) {
        claimed_usd = claimed_usd + claim<USD>(&mut ledger, addrs[k]);
        claimed_eur = claimed_eur + claim<EUR>(&mut ledger, addrs[k]);
        k = k + 1;
    };
    assert!(
        rights_ledger::escrow_value<TST, USD>(&ledger) == distributed_usd - claimed_usd,
    );
    assert!(
        rights_ledger::escrow_value<TST, EUR>(&ledger) == distributed_eur - claimed_eur,
    );

    rights_ledger::destroy_for_testing(ledger);
}

// === DIV-M1: MAX_DIVIDEND_ASSETS register cap + at-cap settlement liveness ===

/// Register exactly MAX_DIVIDEND_ASSETS (16) distinct dividend assets, then the 17th
/// register_dividend_asset aborts with EDividendAssetCapExceeded (the load-bearing hard bound:
/// settle_all ≤ 2·MAX rounds per transfer).
#[test]
#[expected_failure(abort_code = lockstream::rights_ledger::EDividendAssetCapExceeded)]
fun test_register_dividend_asset_cap_exceeded() {
    let mut ledger = new_ledger();
    rights_ledger::register_dividend_asset<TST, R00>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R01>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R02>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R03>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R04>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R05>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R06>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R07>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R08>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R09>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R10>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R11>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R12>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R13>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R14>(&mut ledger);
    rights_ledger::register_dividend_asset<TST, R15>(&mut ledger); // 16th — still OK (at cap)
    // 17th must abort: dividend_assets.length() == 16 == MAX, no longer < MAX
    rights_ledger::register_dividend_asset<TST, R16>(&mut ledger);
    abort 0
}

/// At-cap liveness (INV-4 preserved): with MAX_DIVIDEND_ASSETS registered and distributed,
/// a normal credit / debit / move_balance still succeeds — settle_all runs the full bounded
/// loop (≤ 2·MAX rounds) and the accumulator math stays correct.
#[test]
fun test_settlement_liveness_at_cap() {
    let mut ledger = new_ledger();
    rights_ledger::credit(&mut ledger, A, 100);
    // Register and distribute all 16 dividend assets (1 per share via 100 / 100 supply)
    distribute<R00>(&mut ledger, 100);
    distribute<R01>(&mut ledger, 100);
    distribute<R02>(&mut ledger, 100);
    distribute<R03>(&mut ledger, 100);
    distribute<R04>(&mut ledger, 100);
    distribute<R05>(&mut ledger, 100);
    distribute<R06>(&mut ledger, 100);
    distribute<R07>(&mut ledger, 100);
    distribute<R08>(&mut ledger, 100);
    distribute<R09>(&mut ledger, 100);
    distribute<R10>(&mut ledger, 100);
    distribute<R11>(&mut ledger, 100);
    distribute<R12>(&mut ledger, 100);
    distribute<R13>(&mut ledger, 100);
    distribute<R14>(&mut ledger, 100);
    distribute<R15>(&mut ledger, 100); // 16 registered = MAX

    // credit (settle_all over 16 assets at the old balance, then write)
    rights_ledger::credit(&mut ledger, A, 100); // A = 200
    // debit
    rights_ledger::debit(&mut ledger, A, 50); // A = 150
    // move_balance (settles BOTH sides = up to 2·MAX rounds)
    rights_ledger::move_balance(&mut ledger, A, B, 50); // A = 100, B = 50

    // Accumulator correctness across the bounded loop: A accrued the full round-1 (1 per share
    // × 100) on each of the 16 assets before the credit; spot-check a couple of assets.
    assert!(rights_ledger::claimable_of<TST, R00>(&ledger, A) == 100);
    assert!(rights_ledger::claimable_of<TST, R15>(&ledger, A) == 100);
    assert!(rights_ledger::balance_of(&ledger, A) == 100);
    assert!(rights_ledger::balance_of(&ledger, B) == 50);

    rights_ledger::destroy_for_testing(ledger);
}

/// LCG pseudo-random generator (u128 intermediate prevents u64 multiplication overflow abort)
fun next(seed: u64): u64 {
    ((((seed as u128) * 6364136223846793005 + 1442695040888963407) %
        18446744073709551616) as u64)
}
