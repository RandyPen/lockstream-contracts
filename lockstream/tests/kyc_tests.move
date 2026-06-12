/// Unit tests for the kyc module (§5 / D9 / INV-14).
///
/// Coverage: every failing branch of the is_eligible decision chain (fail-closed),
/// blocked takes priority over allowed, allowed empty = unrestricted, expiry boundary
/// (exactly at expiry instant), revocation takes effect immediately, identity
/// multi-address (cap of 8 and unbind), rebind address-change flow, issuer deactivated
/// cannot attest but existing entries remain valid (§5.4), and the 3-tier address-based
/// authority model (platform_admin / issuer admin / operator, with two-step transfers and
/// per-operator accountability — kyc-authority-redesign-2026-06-12.md REVISED FINAL DIRECTION).
///
/// Authority convention in these tests: ADMIN is the deployer, hence the initial platform_admin;
/// it is also registered as the issuer admin AND as the operator, so a single sender (ADMIN)
/// drives platform / issuer-admin / operator operations. Where a test needs a distinct unauthorized
/// caller or a second institution, it sets the scenario sender explicitly via s.next_tx.
#[test_only]
#[allow(implicit_const_copy)]
module lockstream::kyc_tests;

use sui::clock::{Self, Clock};
use sui::test_scenario::{Self as ts, Scenario};
use lockstream::kyc::{Self, KycRegistry, Requirement};

// === Constants ===

const ADMIN: address = @0xAD;
const USER1: address = @0x101;
const USER2: address = @0x102;
const USER3: address = @0x103;
/// A non-platform-admin / non-issuer-admin / non-operator address (unauthorized caller).
const OUTSIDER: address = @0xBAD;
/// A second institution's admin + operator (used for cross-issuer tests).
const ISSUER2_ADMIN: address = @0x201;
const OPERATOR2: address = @0x202;
/// Recipients for two-step transfer tests.
const NEW_PLATFORM: address = @0x301;
const NEW_ISSUER_ADMIN: address = @0x302;

/// ISO 3166-1 numeric
const HK: u16 = 344;
const US: u16 = 840;
const SG: u16 = 702;

const CLASS_RETAIL: u8 = 0;
const CLASS_PROFESSIONAL: u8 = 1;
const CLASS_INSTITUTIONAL: u8 = 2;

const NOW: u64 = 1_700_000_000_000;
const YEAR_MS: u64 = 31_536_000_000;

const ID_ALICE: vector<u8> = b"identity-alice";
const ID_BOB: vector<u8> = b"identity-bob";

// === Test fixtures ===

/// Standard setup: ADMIN deploys (→ platform_admin), registers issuer #0 with ADMIN as its admin,
/// and adds ADMIN as an operator of issuer #0. Returns the stable issuer_id (0).
/// The scenario's current sender is left as ADMIN.
fun setup(): (Scenario, KycRegistry, u64, Clock) {
    let mut s = ts::begin(ADMIN);
    kyc::init_for_testing(s.ctx());
    s.next_tx(ADMIN);
    let mut registry = s.take_shared<KycRegistry>();
    let mut clock = clock::create_for_testing(s.ctx());
    clock.set_for_testing(NOW);
    let issuer_id = kyc::register_issuer(&mut registry, ADMIN, &clock, s.ctx());
    kyc::add_operator(&mut registry, issuer_id, ADMIN, &clock, s.ctx());
    (s, registry, issuer_id, clock)
}

fun teardown(s: Scenario, registry: KycRegistry, clock: Clock) {
    ts::return_shared(registry);
    clock.destroy_for_testing();
    s.end();
}

/// Register a second institution (admin = ISSUER2_ADMIN) with OPERATOR2 as its operator.
/// Restores the scenario sender to ADMIN on return. Returns the second issuer_id.
fun add_second_issuer(registry: &mut KycRegistry, clock: &Clock, s: &mut Scenario): u64 {
    // platform_admin (ADMIN) registers the institution
    let id2 = kyc::register_issuer(registry, ISSUER2_ADMIN, clock, s.ctx());
    // issuer admin (ISSUER2_ADMIN) adds its operator
    s.next_tx(ISSUER2_ADMIN);
    kyc::add_operator(registry, id2, OPERATOR2, clock, s.ctx());
    s.next_tx(ADMIN);
    id2
}

/// Default attest (sender = current scenario sender, i.e. an operator):
/// HK jurisdiction, professional investor class, one-year validity.
fun attest_default(
    registry: &mut KycRegistry,
    addr: address,
    identity_id: vector<u8>,
    clock: &Clock,
    s: &mut Scenario,
) {
    kyc::attest(
        registry,
        addr,
        identity_id,
        HK,
        CLASS_PROFESSIONAL,
        NOW + YEAR_MS,
        clock,
        s.ctx(),
    );
}

/// A Requirement with no restrictions at all.
fun open_req(): Requirement {
    kyc::new_requirement(vector[], vector[], CLASS_RETAIL)
}

fun nine_addrs(): vector<address> {
    vector[@0xA1, @0xA2, @0xA3, @0xA4, @0xA5, @0xA6, @0xA7, @0xA8, @0xA9]
}

// === Attest and decision chain: happy path and view accessors ===

#[test]
fun attest_then_eligible() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    // All steps of the decision chain pass
    let req = kyc::new_requirement(vector[US], vector[HK, SG], CLASS_PROFESSIONAL);
    assert!(kyc::is_eligible(&registry, USER1, &req, &clock));
    kyc::assert_eligible(&registry, USER1, &req, &clock);
    assert!(kyc::is_valid(&registry, USER1, &clock));

    // View accessors
    assert!(kyc::contains(&registry, USER1));
    assert!(kyc::identity_of(&registry, USER1) == ID_ALICE);
    assert!(kyc::jurisdiction_of(&registry, USER1) == HK);
    assert!(kyc::investor_class_of(&registry, USER1) == CLASS_PROFESSIONAL);
    assert!(kyc::addresses_of(&registry, ID_ALICE) == vector[USER1]);

    // Requirement accessors
    assert!(kyc::blocked_jurisdictions(&req) == vector[US]);
    assert!(kyc::allowed_jurisdictions(&req) == vector[HK, SG]);
    assert!(kyc::min_investor_class(&req) == CLASS_PROFESSIONAL);

    // SBT has been minted to the user address (credential, not used in eligibility checks)
    s.next_tx(ADMIN);
    assert!(ts::has_most_recent_for_address<kyc::KycSbt>(USER1));

    teardown(s, registry, clock);
}

// === Decision chain step 1: entry exists ===

#[test]
fun no_entry_not_eligible() {
    let (s, registry, _id, clock) = setup();
    assert!(!kyc::contains(&registry, USER1));
    assert!(!kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    assert!(!kyc::is_valid(&registry, USER1, &clock));
    assert!(kyc::addresses_of(&registry, ID_ALICE) == vector[]);
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryNotFound)]
fun no_entry_assert_aborts() {
    let (s, registry, _id, clock) = setup();
    kyc::assert_eligible(&registry, USER1, &open_req(), &clock);
    teardown(s, registry, clock);
}

// === Decision chain step 2: not revoked (revocation takes effect immediately) ===

#[test]
fun revoke_takes_effect_immediately() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    // Revoked at the same instant — rejected immediately (no activation delay whatsoever)
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    assert!(!kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    assert!(!kyc::is_valid(&registry, USER1, &clock));
    // Address is retained in the identity address set (quota aggregation records unaffected, §5.4)
    assert!(kyc::addresses_of(&registry, ID_ALICE) == vector[USER1]);

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryRevoked)]
fun revoked_assert_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    kyc::assert_eligible(&registry, USER1, &open_req(), &clock);
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryRevoked)]
fun revoke_twice_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    teardown(s, registry, clock);
}

// === Decision chain step 3: not expired (boundary = entry is invalid at exactly the expiry instant) ===

#[test]
fun expiry_boundary() {
    let (mut s, mut registry, _id, mut clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    // One millisecond before expiry: still valid
    clock.set_for_testing(NOW + YEAR_MS - 1);
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    assert!(kyc::is_valid(&registry, USER1, &clock));

    // Exactly at expires_at: expired (validity interval is half-open, inclusive start exclusive end)
    clock.set_for_testing(NOW + YEAR_MS);
    assert!(!kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    assert!(!kyc::is_valid(&registry, USER1, &clock));

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryExpired)]
fun expired_assert_aborts() {
    let (mut s, mut registry, _id, mut clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    clock.set_for_testing(NOW + YEAR_MS);
    kyc::assert_eligible(&registry, USER1, &open_req(), &clock);
    teardown(s, registry, clock);
}

// === Decision chain step 4: blocked (negative result takes priority) ===

#[test]
fun blocked_jurisdiction_rejected() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::attest(
        &mut registry, USER1, ID_ALICE, US, CLASS_PROFESSIONAL,
        NOW + YEAR_MS, &clock, s.ctx(),
    );
    let req = kyc::new_requirement(vector[US], vector[], CLASS_RETAIL);
    assert!(!kyc::is_eligible(&registry, USER1, &req, &clock));
    // KYC entry itself is valid (only this Requirement rejects)
    assert!(kyc::is_valid(&registry, USER1, &clock));
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EJurisdictionBlocked)]
fun blocked_assert_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::attest(
        &mut registry, USER1, ID_ALICE, US, CLASS_PROFESSIONAL,
        NOW + YEAR_MS, &clock, s.ctx(),
    );
    let req = kyc::new_requirement(vector[US], vector[], CLASS_RETAIL);
    kyc::assert_eligible(&registry, USER1, &req, &clock);
    teardown(s, registry, clock);
}

/// blocked takes priority over allowed: when both lists match, the result is negative
/// (error code is Blocked, not allowed through).
#[test]
#[expected_failure(abort_code = lockstream::kyc::EJurisdictionBlocked)]
fun blocked_takes_priority_over_allowed() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::attest(
        &mut registry, USER1, ID_ALICE, US, CLASS_PROFESSIONAL,
        NOW + YEAR_MS, &clock, s.ctx(),
    );
    let req = kyc::new_requirement(vector[US], vector[US, HK], CLASS_RETAIL);
    assert!(!kyc::is_eligible(&registry, USER1, &req, &clock));
    kyc::assert_eligible(&registry, USER1, &req, &clock);
    teardown(s, registry, clock);
}

// === Decision chain step 5: allowed (empty = unrestricted) ===

#[test]
fun allowed_empty_means_unrestricted() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::attest(
        &mut registry, USER1, ID_ALICE, SG, CLASS_PROFESSIONAL,
        NOW + YEAR_MS, &clock, s.ctx(),
    );
    // allowed is empty: SG is not explicitly listed but is still permitted (only blocked jurisdictions are excluded)
    let req = kyc::new_requirement(vector[US], vector[], CLASS_RETAIL);
    assert!(kyc::is_eligible(&registry, USER1, &req, &clock));
    teardown(s, registry, clock);
}

#[test]
fun allowed_hit_passes() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::attest(
        &mut registry, USER1, ID_ALICE, SG, CLASS_PROFESSIONAL,
        NOW + YEAR_MS, &clock, s.ctx(),
    );
    let req = kyc::new_requirement(vector[US], vector[HK, SG], CLASS_RETAIL);
    assert!(kyc::is_eligible(&registry, USER1, &req, &clock));
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EJurisdictionNotAllowed)]
fun allowed_miss_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::attest(
        &mut registry, USER1, ID_ALICE, SG, CLASS_PROFESSIONAL,
        NOW + YEAR_MS, &clock, s.ctx(),
    );
    let req = kyc::new_requirement(vector[US], vector[HK], CLASS_RETAIL);
    assert!(!kyc::is_eligible(&registry, USER1, &req, &clock));
    kyc::assert_eligible(&registry, USER1, &req, &clock);
    teardown(s, registry, clock);
}

// === Decision chain step 6: investor class ===

#[test]
fun investor_class_boundary() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s); // professional (1)

    // Class exactly equals the threshold: permitted
    let req_eq = kyc::new_requirement(vector[], vector[], CLASS_PROFESSIONAL);
    assert!(kyc::is_eligible(&registry, USER1, &req_eq, &clock));

    // Threshold one level higher: rejected
    let req_inst = kyc::new_requirement(vector[], vector[], CLASS_INSTITUTIONAL);
    assert!(!kyc::is_eligible(&registry, USER1, &req_inst, &clock));

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EInvestorClassTooLow)]
fun investor_class_too_low_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    let req = kyc::new_requirement(vector[], vector[], CLASS_INSTITUTIONAL);
    kyc::assert_eligible(&registry, USER1, &req, &clock);
    teardown(s, registry, clock);
}

// === Attest constraints and re-KYC ===

#[test]
#[expected_failure(abort_code = lockstream::kyc::EAddressAlreadyAttested)]
fun attest_duplicate_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    teardown(s, registry, clock);
}

#[test]
fun reattest_after_revoke() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    assert!(!kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    // Re-KYC: overwrites the revoked entry, no duplicate in the address set
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    assert!(kyc::addresses_of(&registry, ID_ALICE) == vector[USER1]);

    teardown(s, registry, clock);
}

#[test]
fun reattest_with_new_identity_migrates_address_set() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());

    // Re-KYC under a different identity: migrates the address out of the old identity address set
    attest_default(&mut registry, USER1, ID_BOB, &clock, &mut s);
    assert!(kyc::addresses_of(&registry, ID_ALICE) == vector[]);
    assert!(kyc::addresses_of(&registry, ID_BOB) == vector[USER1]);
    assert!(kyc::identity_of(&registry, USER1) == ID_BOB);

    teardown(s, registry, clock);
}

// === Renewal ===

#[test]
fun renew_restores_expired_entry() {
    let (mut s, mut registry, _id, mut clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    clock.set_for_testing(NOW + YEAR_MS); // exactly at expiry
    assert!(!kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    kyc::renew(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryRevoked)]
fun renew_revoked_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    kyc::renew(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryNotFound)]
fun renew_missing_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::renew(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// Renewing an entry issued by another institution → EIssuerMismatch (renewal is restricted to
/// the original issuer or the platform, limiting the blast radius of a "compromised issuer").
#[test]
#[expected_failure(abort_code = lockstream::kyc::EIssuerMismatch)]
fun renew_by_other_issuer_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    // Second institution (simulating a compromised third-party issuer) attempts renewal via its operator
    add_second_issuer(&mut registry, &clock, &mut s);
    s.next_tx(OPERATOR2);
    kyc::renew(&mut registry, USER1, NOW + 10 * YEAR_MS, &clock, s.ctx());
    abort 0
}

/// Original issuer's operator renews its own issued entry: permitted (positive counterpart to
/// renew_by_other_issuer_aborts).
#[test]
fun renew_by_original_issuer_works() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    // The existence of another registered institution does not affect the original issuer's ability to renew
    add_second_issuer(&mut registry, &clock, &mut s);

    kyc::renew(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    assert!(kyc::is_valid(&registry, USER1, &clock));

    teardown(s, registry, clock);
}

/// Platform admin role renewal (fallback path when the original issuer has left or is unreachable),
/// not subject to entry.issuer restrictions.
#[test]
fun renew_by_platform_works() {
    let (mut s, mut registry, _id, mut clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    clock.set_for_testing(NOW + YEAR_MS); // exactly at expiry
    assert!(!kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    kyc::renew_by_platform(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    teardown(s, registry, clock);
}

/// Platform renewing a revoked entry → EEntryRevoked (re-KYC is required after revocation;
/// the platform variant makes no exception either).
#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryRevoked)]
fun renew_by_platform_revoked_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    kyc::renew_by_platform(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// Intentional asymmetry between revocation and renewal: any active operator may revoke
/// an entry issued by another institution (risk-reduction direction — having more parties able to
/// stop bleeding is better than fewer), but cannot renew it (see renew_by_other_issuer_aborts).
#[test]
fun revoke_by_other_issuer_works() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    add_second_issuer(&mut registry, &clock, &mut s);
    s.next_tx(OPERATOR2);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    assert!(!kyc::is_valid(&registry, USER1, &clock));

    teardown(s, registry, clock);
}

// === Platform-level revocation and batch revocation ===

#[test]
fun revoke_by_platform_works() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke_by_platform(&mut registry, USER1, &clock, s.ctx());
    assert!(!kyc::is_valid(&registry, USER1, &clock));
    teardown(s, registry, clock);
}

#[test]
fun revoke_batch_works_and_skips_already_revoked() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    attest_default(&mut registry, USER2, ID_BOB, &clock, &mut s);
    attest_default(&mut registry, USER3, b"identity-carol", &clock, &mut s);

    // USER2 was individually revoked beforehand; batch revocation skips idempotently
    kyc::revoke(&mut registry, USER2, &clock, s.ctx());
    kyc::revoke_batch(&mut registry, vector[USER1, USER2], &clock, s.ctx());

    assert!(!kyc::is_valid(&registry, USER1, &clock));
    assert!(!kyc::is_valid(&registry, USER2, &clock));
    assert!(kyc::is_valid(&registry, USER3, &clock)); // addresses not in the list are unaffected

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryNotFound)]
fun revoke_batch_missing_entry_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke_batch(&mut registry, vector[USER1, USER2], &clock, s.ctx());
    teardown(s, registry, clock);
}

// === Issuer management (§5.4: new attestations stop after deactivation, existing entries remain valid) ===

#[test]
fun deactivated_issuer_entries_remain_valid() {
    let (mut s, mut registry, id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    kyc::deactivate_issuer(&mut registry, id, &clock, s.ctx());

    // Existing entries remain valid until their individual expiry by default (§5.4)
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    assert!(kyc::is_valid(&registry, USER1, &clock));

    // The deactivated issuer's operator can still revoke entries to stop bleeding (the risk-reduction
    // path requires only an active operator, not an active issuer)
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());
    assert!(!kyc::is_valid(&registry, USER1, &clock));

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EIssuerInactive)]
fun deactivated_issuer_cannot_attest() {
    let (mut s, mut registry, id, clock) = setup();
    kyc::deactivate_issuer(&mut registry, id, &clock, s.ctx());
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EIssuerInactive)]
fun deactivated_issuer_cannot_renew() {
    let (mut s, mut registry, id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::deactivate_issuer(&mut registry, id, &clock, s.ctx());
    kyc::renew(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EIssuerInactive)]
fun deactivate_twice_aborts() {
    let (mut s, mut registry, id, clock) = setup();
    kyc::deactivate_issuer(&mut registry, id, &clock, s.ctx());
    kyc::deactivate_issuer(&mut registry, id, &clock, s.ctx());
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EIssuerNotRegistered)]
fun deactivate_unregistered_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    // issuer_id 999 was never registered
    kyc::deactivate_issuer(&mut registry, 999, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// Reactivating a deactivated issuer restores attestation ability (§5.4).
#[test]
fun reactivate_issuer_restores_attest() {
    let (mut s, mut registry, id, clock) = setup();
    kyc::deactivate_issuer(&mut registry, id, &clock, s.ctx());
    kyc::reactivate_issuer(&mut registry, id, &clock, s.ctx());
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    teardown(s, registry, clock);
}

// === 3-tier authority: per-operator accountability and gate checks ===

/// KycAttested records the attesting operator address (ctx.sender()) — on-chain 追责.
/// We verify this indirectly: only the operator's issuer can renew an entry it attested
/// (issuer_id attribution), and a second operator of the SAME issuer can also renew it.
#[test]
fun second_operator_same_issuer_can_renew() {
    let (mut s, mut registry, id, clock) = setup();
    // Add a second operator to the same institution (issuer #0)
    kyc::add_operator(&mut registry, id, OPERATOR2, &clock, s.ctx());
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s); // attested by ADMIN

    // OPERATOR2 (same issuer_id) renews the entry attested by ADMIN: permitted (same institution)
    s.next_tx(OPERATOR2);
    kyc::renew(&mut registry, USER1, NOW + 2 * YEAR_MS, &clock, s.ctx());
    assert!(kyc::is_valid(&registry, USER1, &clock));

    teardown(s, registry, clock);
}

/// register_issuer by a non-platform-admin aborts (ENotPlatformAdmin).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotPlatformAdmin)]
fun register_issuer_by_non_platform_admin_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    s.next_tx(OUTSIDER);
    kyc::register_issuer(&mut registry, OUTSIDER, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// add_operator by a non-issuer-admin aborts (ENotIssuerAdmin).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotIssuerAdmin)]
fun add_operator_by_non_issuer_admin_aborts() {
    let (mut s, mut registry, id, clock) = setup();
    s.next_tx(OUTSIDER);
    kyc::add_operator(&mut registry, id, USER1, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// attest by a non-operator (sender not in the operators table) aborts (EOperatorNotRegistered).
#[test]
#[expected_failure(abort_code = lockstream::kyc::EOperatorNotRegistered)]
fun attest_by_non_operator_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    s.next_tx(OUTSIDER);
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    teardown(s, registry, clock);
}

/// attest by a deactivated operator aborts (EOperatorInactive).
#[test]
#[expected_failure(abort_code = lockstream::kyc::EOperatorInactive)]
fun attest_by_inactive_operator_aborts() {
    let (mut s, mut registry, id, clock) = setup();
    // ADMIN (issuer admin) deactivates a second operator, which then tries to attest
    kyc::add_operator(&mut registry, id, OPERATOR2, &clock, s.ctx());
    kyc::deactivate_operator(&mut registry, OPERATOR2, &clock, s.ctx());
    s.next_tx(OPERATOR2);
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    teardown(s, registry, clock);
}

/// add_operator of an already-registered address aborts (EOperatorAlreadyRegistered).
#[test]
#[expected_failure(abort_code = lockstream::kyc::EOperatorAlreadyRegistered)]
fun add_operator_already_registered_aborts() {
    let (mut s, mut registry, id, clock) = setup();
    // ADMIN is already an operator of issuer #0 (from setup)
    kyc::add_operator(&mut registry, id, ADMIN, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// A reactivated operator can attest again.
#[test]
fun reactivated_operator_can_attest() {
    let (mut s, mut registry, id, clock) = setup();
    kyc::add_operator(&mut registry, id, OPERATOR2, &clock, s.ctx());
    kyc::deactivate_operator(&mut registry, OPERATOR2, &clock, s.ctx());
    kyc::reactivate_operator(&mut registry, OPERATOR2, &clock, s.ctx());
    s.next_tx(OPERATOR2);
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));
    teardown(s, registry, clock);
}

/// An issuer admin cannot manage another institution's operators (ENotIssuerAdmin).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotIssuerAdmin)]
fun deactivate_operator_by_other_issuer_admin_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    add_second_issuer(&mut registry, &clock, &mut s); // OPERATOR2 belongs to issuer #1 (admin ISSUER2_ADMIN)
    // ADMIN (admin of issuer #0) tries to deactivate OPERATOR2 (issuer #1): rejected
    kyc::deactivate_operator(&mut registry, OPERATOR2, &clock, s.ctx());
    teardown(s, registry, clock);
}

// === Platform admin two-step transfer ===

#[test]
fun platform_admin_two_step_transfer_works() {
    let (mut s, mut registry, _id, clock) = setup();
    // ADMIN proposes NEW_PLATFORM
    kyc::propose_platform_admin(&mut registry, NEW_PLATFORM, &clock, s.ctx());
    // NEW_PLATFORM accepts
    s.next_tx(NEW_PLATFORM);
    kyc::accept_platform_admin(&mut registry, &clock, s.ctx());

    // NEW_PLATFORM can now register an issuer; the old ADMIN can no longer (verified in a separate test)
    kyc::register_issuer(&mut registry, NEW_PLATFORM, &clock, s.ctx());

    teardown(s, registry, clock);
}

/// Before accept, the current platform_admin retains authority and may cancel the nomination.
#[test]
fun platform_admin_cancel_proposal_works() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::propose_platform_admin(&mut registry, NEW_PLATFORM, &clock, s.ctx());
    kyc::cancel_platform_admin_proposal(&mut registry, &clock, s.ctx());
    // ADMIN still platform_admin: can register
    kyc::register_issuer(&mut registry, ADMIN, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// An address that is not the nominated recipient cannot accept (ENotPendingHolder).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotPendingHolder)]
fun platform_admin_accept_by_wrong_address_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::propose_platform_admin(&mut registry, NEW_PLATFORM, &clock, s.ctx());
    s.next_tx(OUTSIDER);
    kyc::accept_platform_admin(&mut registry, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// propose_platform_admin by a non-platform-admin aborts (ENotPlatformAdmin).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotPlatformAdmin)]
fun propose_platform_admin_by_outsider_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    s.next_tx(OUTSIDER);
    kyc::propose_platform_admin(&mut registry, OUTSIDER, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// accept with no pending nomination aborts (ENoPendingTransfer).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENoPendingTransfer)]
fun platform_admin_accept_without_pending_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    s.next_tx(NEW_PLATFORM);
    kyc::accept_platform_admin(&mut registry, &clock, s.ctx());
    teardown(s, registry, clock);
}

// === Issuer admin two-step transfer ===

#[test]
fun issuer_admin_two_step_transfer_works() {
    let (mut s, mut registry, id, clock) = setup();
    // Current admin (ADMIN) proposes NEW_ISSUER_ADMIN
    kyc::propose_issuer_admin(&mut registry, id, NEW_ISSUER_ADMIN, &clock, s.ctx());
    // NEW_ISSUER_ADMIN accepts
    s.next_tx(NEW_ISSUER_ADMIN);
    kyc::accept_issuer_admin(&mut registry, id, &clock, s.ctx());

    // NEW_ISSUER_ADMIN can now add operators for issuer #0
    kyc::add_operator(&mut registry, id, OPERATOR2, &clock, s.ctx());

    teardown(s, registry, clock);
}

/// propose_issuer_admin by a non-admin aborts (ENotIssuerAdmin).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotIssuerAdmin)]
fun propose_issuer_admin_by_outsider_aborts() {
    let (mut s, mut registry, id, clock) = setup();
    s.next_tx(OUTSIDER);
    kyc::propose_issuer_admin(&mut registry, id, OUTSIDER, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// Issuer-admin nomination can be cancelled by the current admin before accept.
#[test]
fun issuer_admin_cancel_proposal_works() {
    let (mut s, mut registry, id, clock) = setup();
    kyc::propose_issuer_admin(&mut registry, id, NEW_ISSUER_ADMIN, &clock, s.ctx());
    kyc::cancel_issuer_admin_proposal(&mut registry, id, &clock, s.ctx());
    // ADMIN still issuer admin: can add operators
    kyc::add_operator(&mut registry, id, OPERATOR2, &clock, s.ctx());
    teardown(s, registry, clock);
}

// === rotate_issuer_admin (platform recovery override) ===

#[test]
fun rotate_issuer_admin_recovery_works() {
    let (mut s, mut registry, id, clock) = setup();
    // Platform_admin (ADMIN) rotates issuer #0's admin to NEW_ISSUER_ADMIN (recovery override)
    kyc::rotate_issuer_admin(&mut registry, id, NEW_ISSUER_ADMIN, &clock, s.ctx());

    // The new admin can manage operators; the old admin (ADMIN) cannot (verified separately)
    s.next_tx(NEW_ISSUER_ADMIN);
    kyc::add_operator(&mut registry, id, OPERATOR2, &clock, s.ctx());

    teardown(s, registry, clock);
}

/// After rotation, the old admin loses issuer-admin authority (ENotIssuerAdmin).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotIssuerAdmin)]
fun rotate_issuer_admin_revokes_old_admin() {
    let (mut s, mut registry, id, clock) = setup();
    kyc::rotate_issuer_admin(&mut registry, id, NEW_ISSUER_ADMIN, &clock, s.ctx());
    // ADMIN (old admin) tries to add an operator: rejected
    kyc::add_operator(&mut registry, id, OPERATOR2, &clock, s.ctx());
    teardown(s, registry, clock);
}

/// rotate_issuer_admin by a non-platform-admin aborts (ENotPlatformAdmin).
#[test]
#[expected_failure(abort_code = lockstream::kyc::ENotPlatformAdmin)]
fun rotate_issuer_admin_by_outsider_aborts() {
    let (mut s, mut registry, id, clock) = setup();
    s.next_tx(OUTSIDER);
    kyc::rotate_issuer_admin(&mut registry, id, OUTSIDER, &clock, s.ctx());
    teardown(s, registry, clock);
}

// === Identity multi-address and D9 (cap of 8 + unbind) ===

#[test]
fun identity_multi_address_up_to_cap() {
    let (mut s, mut registry, _id, clock) = setup();
    let addrs = nine_addrs();
    let max = kyc::max_addresses_per_identity(); // 8
    max.do!(|i| attest_default(&mut registry, addrs[i], ID_ALICE, &clock, &mut s));

    let bound = kyc::addresses_of(&registry, ID_ALICE);
    assert!(bound.length() == max);
    max.do!(|i| {
        assert!(bound.contains(&addrs[i]));
        assert!(kyc::identity_of(&registry, addrs[i]) == ID_ALICE);
    });
    // Other identities are unaffected
    attest_default(&mut registry, USER1, ID_BOB, &clock, &mut s);
    assert!(kyc::addresses_of(&registry, ID_BOB) == vector[USER1]);

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::ETooManyAddresses)]
fun ninth_address_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    let addrs = nine_addrs();
    addrs.do!(|addr| attest_default(&mut registry, addr, ID_ALICE, &clock, &mut s));
    teardown(s, registry, clock);
}

#[test]
fun unbind_frees_slot_for_new_address() {
    let (mut s, mut registry, _id, clock) = setup();
    let addrs = nine_addrs();
    let max = kyc::max_addresses_per_identity();
    max.do!(|i| attest_default(&mut registry, addrs[i], ID_ALICE, &clock, &mut s));

    // D9: to exceed the cap, must first unbind (revoke → unbind) before binding a new address
    kyc::revoke(&mut registry, addrs[0], &clock, s.ctx());
    kyc::unbind(&mut registry, addrs[0], &clock, s.ctx());
    assert!(!kyc::contains(&registry, addrs[0]));
    let bound = kyc::addresses_of(&registry, ID_ALICE);
    assert!(bound.length() == max - 1);
    assert!(!bound.contains(&addrs[0]));

    // The 9th address can now be bound
    attest_default(&mut registry, addrs[8], ID_ALICE, &clock, &mut s);
    assert!(kyc::addresses_of(&registry, ID_ALICE).length() == max);
    assert!(kyc::is_eligible(&registry, addrs[8], &open_req(), &clock));

    teardown(s, registry, clock);
}

/// Unbinding an active entry: rejected (prevents punching holes in identity quota aggregation).
#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryNotRevoked)]
fun unbind_active_entry_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::unbind(&mut registry, USER1, &clock, s.ctx());
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryNotFound)]
fun unbind_missing_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::unbind(&mut registry, USER1, &clock, s.ctx());
    teardown(s, registry, clock);
}

#[test]
fun unbind_by_platform_and_rebind_fresh() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke_by_platform(&mut registry, USER1, &clock, s.ctx());
    kyc::unbind_by_platform(&mut registry, USER1, &clock, s.ctx());

    // Address set cleared, identity record fully removed
    assert!(kyc::addresses_of(&registry, ID_ALICE) == vector[]);
    assert!(!kyc::contains(&registry, USER1));

    // After unbind, the address can be re-attested (under any identity)
    attest_default(&mut registry, USER1, ID_BOB, &clock, &mut s);
    assert!(kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    teardown(s, registry, clock);
}

// === rebind_address address-change flow (§5.4) ===

#[test]
fun rebind_flow() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);

    kyc::rebind_address(
        &mut registry, USER1, USER2, NOW + 2 * YEAR_MS, &clock, s.ctx(),
    );

    // Old address: revoked, frozen across the entire platform
    assert!(!kyc::is_valid(&registry, USER1, &clock));
    assert!(!kyc::is_eligible(&registry, USER1, &open_req(), &clock));

    // New address: same identity, attributes inherited, immediately eligible
    assert!(kyc::is_eligible(&registry, USER2, &open_req(), &clock));
    assert!(kyc::identity_of(&registry, USER2) == ID_ALICE);
    assert!(kyc::jurisdiction_of(&registry, USER2) == HK);
    assert!(kyc::investor_class_of(&registry, USER2) == CLASS_PROFESSIONAL);

    // Identity address set contains both old and new addresses (quota records unaffected, §5.4)
    let bound = kyc::addresses_of(&registry, ID_ALICE);
    assert!(bound.length() == 2);
    assert!(bound.contains(&USER1) && bound.contains(&USER2));

    // New address receives a new SBT
    s.next_tx(ADMIN);
    assert!(ts::has_most_recent_for_address<kyc::KycSbt>(USER2));

    teardown(s, registry, clock);
}

/// Lost-key stop-bleed scenario: old entry was revoked in advance; rebind can still complete the new-address attest.
#[test]
fun rebind_after_prior_revoke() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::revoke(&mut registry, USER1, &clock, s.ctx());

    kyc::rebind_address(
        &mut registry, USER1, USER2, NOW + 2 * YEAR_MS, &clock, s.ctx(),
    );
    assert!(kyc::is_eligible(&registry, USER2, &open_req(), &clock));
    assert!(kyc::identity_of(&registry, USER2) == ID_ALICE);

    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EIdentityMismatch)]
fun rebind_identity_mismatch_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    attest_default(&mut registry, USER2, ID_BOB, &clock, &mut s);
    // USER2 belongs to a different identity and cannot be used as a rebind target for USER1
    kyc::rebind_address(
        &mut registry, USER1, USER2, NOW + 2 * YEAR_MS, &clock, s.ctx(),
    );
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EAddressAlreadyAttested)]
fun rebind_to_active_same_identity_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    attest_default(&mut registry, USER2, ID_ALICE, &clock, &mut s);
    // Target address already has an active entry under the same identity: overwrite rejected
    kyc::rebind_address(
        &mut registry, USER1, USER2, NOW + 2 * YEAR_MS, &clock, s.ctx(),
    );
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EEntryNotFound)]
fun rebind_missing_old_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    kyc::rebind_address(
        &mut registry, USER1, USER2, NOW + 2 * YEAR_MS, &clock, s.ctx(),
    );
    teardown(s, registry, clock);
}

#[test]
#[expected_failure(abort_code = lockstream::kyc::EIssuerInactive)]
fun rebind_by_inactive_issuer_aborts() {
    let (mut s, mut registry, id, clock) = setup();
    attest_default(&mut registry, USER1, ID_ALICE, &clock, &mut s);
    kyc::deactivate_issuer(&mut registry, id, &clock, s.ctx());
    kyc::rebind_address(
        &mut registry, USER1, USER2, NOW + 2 * YEAR_MS, &clock, s.ctx(),
    );
    teardown(s, registry, clock);
}

/// rebind is also subject to the D9 cap: must unbind first when the address set is full.
#[test]
#[expected_failure(abort_code = lockstream::kyc::ETooManyAddresses)]
fun rebind_over_cap_aborts() {
    let (mut s, mut registry, _id, clock) = setup();
    let addrs = nine_addrs();
    let max = kyc::max_addresses_per_identity();
    max.do!(|i| attest_default(&mut registry, addrs[i], ID_ALICE, &clock, &mut s));
    kyc::rebind_address(
        &mut registry, addrs[0], addrs[8], NOW + 2 * YEAR_MS, &clock, s.ctx(),
    );
    teardown(s, registry, clock);
}
