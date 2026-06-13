/// §3 Policy rules for controlled actions (mounted on TokenPolicy<T>; see issuance flow
/// step 4). Each rule synchronously updates the RightsLedger (ADR-008) inside
/// add_approval; the ledger write carries an internal dividend-settlement hook (§8.1).
///
/// Mounting table (§3):
/// | action    | rule                                                              |
/// |-----------|-------------------------------------------------------------------|
/// | transfer  | KYC both ends (ADR-011) + freeze table + lockup table (§7.4)     |
/// | to_coin   | authorized adapter witness + freeze table + lockup table         |
/// |           |   (prevents locked balance escaping via DeFi)                    |
/// | from_coin | KYC (sender) + freeze table                                      |
///
/// Note: the spend action (custodial-mapping redemption/burn, ADR-010) belongs to
/// the custody module; its rule is not included in this Phase 1 skeleton.
module lockstream::rules;

use std::type_name::{Self, TypeName};
use sui::clock::Clock;
use sui::event;
use sui::token::{Self, TokenPolicy, ActionRequest};
use lockstream::compliance_registry::{Self, ComplianceRegistry};
use lockstream::kyc::{Self, KycRegistry};
use lockstream::regulated_registry::{Self, RegulatedAssetRegistry};
use lockstream::rights_ledger::{Self, RightsLedger};

// === Error codes (5000 range, §3) ===
// Eligibility failures (entry absent / revoked / expired / jurisdiction / tier) are
// surfaced by kyc::assert_eligible via a direct abort carrying a typed error code in
// the 3000 range (§5.3 decision chain, INV-14 fail-closed) —
// this range does not re-define eligibility error codes (slots 5002/5003 are
// intentionally vacant; do not repurpose them).

/// transfer/from_coin/to_coin: sender is in the freeze table (§5.5 / ADR-009)
const ESenderFrozen: u64 = 5000;
/// transfer: recipient is in the freeze table
const ERecipientFrozen: u64 = 5001;
/// transfer/to_coin: amount exceeds transferable balance = ledger balance − unlocked amount (§7.4)
const EExceedsTransferable: u64 = 5004;
/// to_coin: witness is not in the authorized adapter list (§3 rights gate)
const EAdapterNotAuthorized: u64 = 5005;
/// transfer: ActionRequest has no recipient
const ENoRecipient: u64 = 5006;

// === Rule witnesses (type tags mounted into TokenPolicy) ===

/// §3 Rule witness for the transfer action.
public struct KycTransferRule has drop {}

/// §3 Rule witness for the from_coin action.
public struct KycFromCoinRule has drop {}

/// §3 Rule witness for the to_coin action.
public struct AdapterToCoinRule has drop {}

// === Events (§8.4 raw material for tax/compliance reports: identity_id + gross amount + timestamp) ===

/// §3 Token<T> rights-form transfer (transfer action approved).
/// Generic over T so indexers can filter by MoveEventType<...::TokenTransferred<T>> per asset.
public struct TokenTransferred<phantom T> has copy, drop {
    ledger: ID,
    sender: address,
    sender_identity_id: vector<u8>,
    recipient: address,
    recipient_identity_id: vector<u8>,
    /// gross amount
    amount: u64,
    timestamp_ms: u64,
}

/// §3 Coin → Token (from_coin, the sole rights gate).
/// Generic over T so indexers can filter by MoveEventType<...::TokenWrapped<T>> per asset.
public struct TokenWrapped<phantom T> has copy, drop {
    ledger: ID,
    addr: address,
    identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
}

/// §3 Token → Coin (to_coin, authorized adapters only).
/// Generic over T so indexers can filter by MoveEventType<...::TokenUnwrapped<T>> per asset.
public struct TokenUnwrapped<phantom T> has copy, drop {
    ledger: ID,
    addr: address,
    identity_id: vector<u8>,
    /// type of the adapter witness that processed this unwrap
    adapter: TypeName,
    amount: u64,
    timestamp_ms: u64,
}

// === Rule verification entry points (sit between token::transfer etc. and confirm_request in a PTB) ===

/// §3 transfer rule:
/// 1. Both sender and recipient pass the asset-level Requirement (ADR-011; queried
///    from KycRegistry; failure aborts with a typed error code in the kyc 3000 range);
/// 2. Neither end is in the freeze table (§5.5 / ADR-009);
/// 3. amount ≤ transferable balance = ledger balance − unlocked amount (§7.4,
///    computed live against Clock; also enforces INV-12 dead-Token laziness —
///    balance is 0 after ledger invalidation, so stale objects are rejected);
/// 4. Ledger transfer entry sender → recipient (ADR-008; atomic with approve in the
///    same function; rights_ledger internally settles both ends' dividend pending
///    first, ADR-013 — no separate settle call needed here);
/// 5. add_approval(KycTransferRule).
public fun verify_transfer<T>(
    _policy: &TokenPolicy<T>,
    registry: &ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    request: &mut ActionRequest<T>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let sender = token::sender(request);
    let recipient_opt = token::recipient(request);
    // fail-closed (INV-14): transfer requests without a recipient are rejected outright
    assert!(recipient_opt.is_some(), ENoRecipient);
    let recipient = recipient_opt.destroy_some();
    let amount = token::amount(request);

    // 1. Both-end eligibility (asset-level Requirement, read from ComplianceRegistry, §5.3 caller table)
    let requirement = compliance_registry::requirement(registry);
    kyc::assert_eligible(kyc, sender, &requirement, clock);
    kyc::assert_eligible(kyc, recipient, &requirement, clock);
    // 2. Both-end freeze table (§5.5: present in table = all operations on this asset frozen)
    assert!(!compliance_registry::is_frozen(registry, sender), ESenderFrozen);
    assert!(!compliance_registry::is_frozen(registry, recipient), ERecipientFrozen);
    // 3. Lockup table (§7.4: transferable balance = ledger balance − unlocked amount)
    assert!(
        amount <= compliance_registry::transferable_balance(registry, ledger, sender, clock),
        EExceedsTransferable,
    );
    // 4. Atomic ledger transfer entry (ADR-008; internally settles dividend pending for both ends first, INV-4)
    rights_ledger::move_balance(ledger, sender, recipient, amount);

    event::emit(TokenTransferred<T> {
        ledger: object::id(ledger),
        sender,
        sender_identity_id: kyc::identity_of(kyc, sender),
        recipient,
        recipient_identity_id: kyc::identity_of(kyc, recipient),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });

    // 5. approve (atomic with ledger write in the same function; closes the §11.2 "approve-without-recording" loophole)
    token::add_approval(KycTransferRule {}, request, ctx);
}

/// §3 from_coin rule (the sole rights gate for Coin → Token):
/// 1. sender passes the asset-level Requirement (queried from KycRegistry; failure
///    aborts with a typed error code in the kyc 3000 range);
/// 2. sender is not in the freeze table;
/// 3. Ledger credit (ADR-008; internally settles dividend pending first, ADR-013);
/// 4. add_approval(KycFromCoinRule).
/// Non-KYC addresses can never enter the rights form even if they hold Coin<T> (§3).
public fun verify_from_coin<T>(
    _policy: &TokenPolicy<T>,
    registry: &ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    request: &mut ActionRequest<T>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let sender = token::sender(request);
    let amount = token::amount(request);

    // 1. sender eligibility (asset-level Requirement)
    let requirement = compliance_registry::requirement(registry);
    kyc::assert_eligible(kyc, sender, &requirement, clock);
    // 2. Freeze table
    assert!(!compliance_registry::is_frozen(registry, sender), ESenderFrozen);
    // 3. Ledger credit (ADR-008; internally settles dividend pending first, INV-4)
    rights_ledger::credit(ledger, sender, amount);

    event::emit(TokenWrapped<T> {
        ledger: object::id(ledger),
        addr: sender,
        identity_id: kyc::identity_of(kyc, sender),
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });

    // 4. Approve
    token::add_approval(KycFromCoinRule {}, request, ctx);
}

/// §3 to_coin rule (ordinary users cannot directly exchange Token for bare Coin):
/// 1. Witness W is admitted by the to_coin gate: either an official adapter (the global
///    default set in regulated_registry — default-on for every restricted asset) or
///    explicitly allowed for this asset via the per-asset override table. A per-asset
///    override (allow/deny) wins over the global default (§11.1.2 boundary 4);
/// 2. sender passes the asset-level Requirement and is not in the freeze table
///    (§9.1: adapters re-verify eligibility against KycRegistry on every operation);
/// 3. amount ≤ transferable balance (§7.4; to_coin must apply the same check,
///    otherwise locked balances can escape via DeFi adapters);
/// 4. Ledger debit (ADR-008; internally settles dividend pending first, ADR-013);
/// 5. add_approval(AdapterToCoinRule).
public fun verify_to_coin<T, W: drop>(
    _adapter_witness: W,
    _policy: &TokenPolicy<T>,
    registry: &ComplianceRegistry<T>,
    regulated: &RegulatedAssetRegistry,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    request: &mut ActionRequest<T>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let sender = token::sender(request);
    let amount = token::amount(request);
    let adapter = type_name::with_defining_ids<W>();

    // 1. Adapter authorization (witness is passed by value — a true witness with no public
    //    constructor can only be instantiated by the adapter module itself). A per-asset
    //    override (allow/deny) wins over the global official-adapter default; absent an
    //    override, an official adapter is admitted (default-on).
    let ov = compliance_registry::adapter_override(registry, adapter);
    let allowed = if (ov.is_some()) {
        *ov.borrow()
    } else {
        regulated_registry::is_official_adapter(regulated, adapter)
    };
    assert!(allowed, EAdapterNotAuthorized);
    // 2. sender eligibility + freeze table
    let requirement = compliance_registry::requirement(registry);
    kyc::assert_eligible(kyc, sender, &requirement, clock);
    assert!(!compliance_registry::is_frozen(registry, sender), ESenderFrozen);
    // 3. Lockup table (prevents locked balance escaping via DeFi, INV-5)
    assert!(
        amount <= compliance_registry::transferable_balance(registry, ledger, sender, clock),
        EExceedsTransferable,
    );
    // 4. Ledger debit (ADR-008; internally settles dividend pending first, INV-4)
    rights_ledger::debit(ledger, sender, amount);

    event::emit(TokenUnwrapped<T> {
        ledger: object::id(ledger),
        addr: sender,
        identity_id: kyc::identity_of(kyc, sender),
        adapter,
        amount,
        timestamp_ms: clock.timestamp_ms(),
    });

    // 5. Approve
    token::add_approval(AdapterToCoinRule {}, request, ctx);
}

// === Test support (event fields are not readable across modules; provide value-equivalent constructors for assertions) ===

#[test_only]
public fun token_transferred_for_testing<T>(
    ledger: ID,
    sender: address,
    sender_identity_id: vector<u8>,
    recipient: address,
    recipient_identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
): TokenTransferred<T> {
    TokenTransferred<T> {
        ledger,
        sender,
        sender_identity_id,
        recipient,
        recipient_identity_id,
        amount,
        timestamp_ms,
    }
}

#[test_only]
public fun token_wrapped_for_testing<T>(
    ledger: ID,
    addr: address,
    identity_id: vector<u8>,
    amount: u64,
    timestamp_ms: u64,
): TokenWrapped<T> {
    TokenWrapped<T> { ledger, addr, identity_id, amount, timestamp_ms }
}

#[test_only]
public fun token_unwrapped_for_testing<T>(
    ledger: ID,
    addr: address,
    identity_id: vector<u8>,
    adapter: TypeName,
    amount: u64,
    timestamp_ms: u64,
): TokenUnwrapped<T> {
    TokenUnwrapped<T> { ledger, addr, identity_id, adapter, amount, timestamp_ms }
}
