/// Restricted asset OTW (test-only): module name uppercased to match struct + drop-only = valid OTW shape,
/// instantiated via sui::test_utils::create_one_time_witness.
#[test_only]
module lockstream::test_asset {
    public struct TEST_ASSET has drop {}
}

/// §4 Issuance template unit tests: create_asset end-to-end (ADR-014 coin_registry flow).
///
/// INV-6 (cap must not escape) note: this invariant is enforced at the signature-review level —
/// none of the public functions in issuance or compliance_registry have paths that return or
/// lend out TreasuryCap / DenyCapV2 / TokenPolicyCap / MetadataCap
/// (all four caps flow only within the single create_asset transaction before being injected into the shared ComplianceRegistry).
/// It is impossible to write a runtime assertion for "a signature does not exist" under the Move type system;
/// the conclusion is verified by code review.
#[test_only]
module lockstream::issuance_tests {
    use std::type_name;
    use sui::clock;
    use sui::test_scenario as ts;
    use sui::test_utils;
    use sui::token::{Self, TokenPolicy};
    use lockstream::compliance_registry::{Self as cr, ComplianceRegistry};
    use lockstream::issuance;
    use lockstream::kyc::{Self, Requirement};
    use lockstream::rights_ledger::{Self as rl, RightsLedger};
    use lockstream::rules;
    use lockstream::test_asset::TEST_ASSET;

    const ADMIN: address = @0xAD;

    fun open_requirement(): Requirement {
        kyc::new_requirement(vector[], vector[], 0)
    }

    fun create_test_asset(mode: u8, s: &mut ts::Scenario) {
        issuance::create_asset(
            test_utils::create_one_time_witness<TEST_ASSET>(),
            6,
            b"TST",
            b"Test Asset",
            b"unit test asset",
            b"https://example.com/icon.svg",
            mode,
            open_requirement(),
            s.ctx(),
        );
    }

    /// §4 Five-step issuance flow end-to-end: ComplianceRegistry / TokenPolicy / RightsLedger
    /// all shared objects are in place, roles assigned to deployer, rules mounted per §3 table, spend disabled.
    #[test]
    fun create_asset_end_to_end() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        create_test_asset(cr::mode_native(), &mut s);

        s.next_tx(ADMIN);
        let registry = s.take_shared<ComplianceRegistry<TEST_ASSET>>();
        let policy = s.take_shared<TokenPolicy<TEST_ASSET>>();
        let ledger = s.take_shared<RightsLedger<TEST_ASSET>>();

        // Role ACL initially granted to deployer (§4)
        assert!(cr::issuer(&registry) == ADMIN);
        assert!(cr::kyc_admin(&registry) == ADMIN);
        assert!(cr::guardian(&registry) == ADMIN);
        // Asset mode and admission parameters
        assert!(cr::mode(&registry) == cr::mode_native());
        assert!(cr::requirement(&registry) == open_requirement());

        // §3 mount table: transfer → KycTransferRule
        let transfer_rules = token::rules(&policy, &token::transfer_action());
        assert!(transfer_rules.length() == 1);
        assert!(transfer_rules.contains(&type_name::with_defining_ids<rules::KycTransferRule>()));
        // to_coin → AdapterToCoinRule
        let to_coin_rules = token::rules(&policy, &token::to_coin_action());
        assert!(to_coin_rules.length() == 1);
        assert!(to_coin_rules.contains(&type_name::with_defining_ids<rules::AdapterToCoinRule>()));
        // from_coin → KycFromCoinRule
        let from_coin_rules = token::rules(&policy, &token::from_coin_action());
        assert!(from_coin_rules.length() == 1);
        assert!(from_coin_rules.contains(&type_name::with_defining_ids<rules::KycFromCoinRule>()));
        // spend not allowed: native mode must disable this action (§11.2)
        assert!(!token::is_allowed(&policy, &token::spend_action()));

        // Registry initially empty (§6)
        assert!(rl::total_supply(&ledger) == 0);
        assert!(rl::retired(&ledger) == 0);
        assert!(rl::balance_of(&ledger, ADMIN) == 0);
        // Frozen table / lock table / adapter table initially empty
        assert!(!cr::is_frozen(&registry, ADMIN));
        assert!(cr::locked_amount(&registry, ADMIN, &clock) == 0);
        assert!(cr::transferable_balance(&registry, &ledger, ADMIN, &clock) == 0);

        ts::return_shared(registry);
        ts::return_shared(policy);
        ts::return_shared(ledger);
        clock.destroy_for_testing();
        s.end();
    }

    /// ADR-010 custodial mapping mode creation.
    #[test]
    fun create_asset_custodial_mode() {
        let mut s = ts::begin(ADMIN);
        let clock = clock::create_for_testing(s.ctx());
        create_test_asset(cr::mode_custodial(), &mut s);

        s.next_tx(ADMIN);
        let registry = s.take_shared<ComplianceRegistry<TEST_ASSET>>();
        assert!(cr::mode(&registry) == cr::mode_custodial());

        ts::return_shared(registry);
        clock.destroy_for_testing();
        s.end();
    }

    /// ADR-010 explicitly excludes synthetic assets: invalid mode rejected.
    #[test, expected_failure(abort_code = 1000, location = lockstream::issuance)]
    fun create_asset_invalid_mode_aborts() {
        let mut s = ts::begin(ADMIN);
        create_test_asset(2, &mut s);
        abort 0
    }
}
