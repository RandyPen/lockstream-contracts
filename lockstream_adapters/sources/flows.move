/// ADR-016 compliance envelopes + leg proofs (hot-potato PTB collaboration layer).
///
/// Three transient value kinds pack "per-leg typed compliance checks" into the
/// unified <A, B> operation signatures:
/// - LegProof (drop-only): eligibility proof; regulated leg = requirement +
///   freeze table (≡ old shells' assert_caller_eligible), open leg =
///   RegulatedAssetRegistry not-registered assertion;
/// - Inflow<T> (no abilities): deposit envelope; the regulated leg is
///   constructed through the full verify_to_coin gate (≡ old unwrap_token /
///   restricted_to_coin), the open leg through the not-registered assertion
///   (≡ old deposit_unrestricted's ADP-M2 gate);
/// - Outflow<T> (no abilities): withdrawal envelope, constructible only by
///   adapter modules; unloading is one of two — outflow_to_token (≡ old
///   rewrap_coin / restricted_to_token_keep) or outflow_to_coin (≡ old
///   send_or_destroy, clmm:754 / dlmm:857).
///
/// Mutual exclusivity is enforcement (ADR-016 §5.1): a registered asset aborts
/// at all three of prove_open_leg / inflow_from_coin / outflow_to_coin; an open
/// asset cannot produce the regulated path's arguments (no ComplianceRegistry<T>
/// exists for it).
///
/// Audit invariant: this module contains no third public path that consumes or
/// unpacks Inflow/Outflow (the full consumer set = consume_inflow (package
/// internal) / outflow_to_token / outflow_to_coin).
module lockstream_adapters::flows;

use std::type_name::{Self, TypeName};
use sui::balance::Balance;
use sui::clock::Clock;
use sui::coin::{Self, Coin};
use sui::token::{Self, Token, TokenPolicy};
use lockstream::compliance_registry::{Self as compliance, ComplianceRegistry};
use lockstream::kyc::{Self, KycRegistry};
use lockstream::regulated_registry::{Self, RegulatedAssetRegistry};
use lockstream::rights_ledger::RightsLedger;
use lockstream::rules;

// === Error codes (8400–8499; this package's 8000-range is partitioned by module,
// continuing after dlmm's 8300 segment) ===

/// prove_open_leg: T is registered as a regulated asset, open-leg proof refused
/// (the closing point of H-A1 bypass route 2).
const ELegAssetRegulated: u64 = 8400;
/// inflow_from_coin: T is registered as a regulated asset, bare-Coin deposit
/// refused (≡ the inbound side of old 8103 ERegulatedCounterparty).
const EInflowAssetRegulated: u64 = 8401;
/// outflow_to_coin: T is registered as a regulated asset, bare-Coin withdrawal
/// refused (≡ old 8204/8304 ERegulatedAsset).
const EOutflowAssetRegulated: u64 = 8402;
/// assert_legs: the proof's asset does not match the operation function's
/// generic type argument (includes "the same proof fed to both legs").
const ELegAssetMismatch: u64 = 8403;
/// assert_legs: the proof's addr is not this transaction's sender (proofs are
/// not transferable / lendable).
const ELegAddrMismatch: u64 = 8404;
/// prove_regulated_leg: the constructor is in this asset's freeze table
/// (≡ old 8100/8200/8300 SenderFrozen).
const EProverFrozen: u64 = 8405;
/// consume_inflow: the Inflow was constructed by a different adapter's witness
/// (Q4 binding assertion, closes cross-adapter mixing).
const EInflowAdapterMismatch: u64 = 8406;

// === LegProof: leg eligibility proof (drop-only: not storable / copyable /
// cross-tx — naturally fresh) ===

/// asset uses the type_name::with_defining_ids convention (consistent with
/// regulated_registry / authorize_adapter); addr = the tx sender at construction
/// time; regulated records which constructor was used (for events' restricted
/// field). drop only: fields are private + no getter exposes construction
/// ability, so it cannot be forged externally.
public struct LegProof has drop {
    asset: TypeName,
    addr: address,
    regulated: bool,
}

/// Regulated-leg proof: requirement + freeze table, i.e. the old shells' entry
/// eligibility check.
/// ≡ old assert_caller_eligible (clmm_adapter.move:689-699 /
///   deepbook_adapter.move:155-165 / dlmm_adapter.move same name; check content
///   and order are bit-identical: 3000-range KYC chain first, then freeze table).
/// Note the &ComplianceRegistry<T> argument is itself the proof that "T is a
/// genuine regulated asset" (it can only be produced via issuance::create_asset),
/// so there is no need to consult the RegulatedAssetRegistry.
public fun prove_regulated_leg<T>(
    registry: &ComplianceRegistry<T>,
    kyc: &KycRegistry,
    clock: &Clock,
    ctx: &TxContext,
): LegProof {
    let addr = ctx.sender();
    let requirement = compliance::requirement(registry);
    kyc::assert_eligible(kyc, addr, &requirement, clock); // 3000-range fail-closed (INV-14)
    assert!(!compliance::is_frozen(registry, addr), EProverFrozen); // ≡ old ESenderFrozen/ECallerFrozen
    LegProof { asset: type_name::with_defining_ids<T>(), addr, regulated: true }
}

/// Open-leg proof: asserts not-registered only (fail-open point, ADR-016 §7.3 /
/// re-audit H-1 same root). A registered regulated asset aborts here — H-A1's
/// second bypass route is closed at this point (sketch §C scenario 3).
/// [Correction to ADR §5.1 (F-1)] the original signature was missing ctx:
/// LegProof.addr needs the tx sender.
public fun prove_open_leg<T>(regulated: &RegulatedAssetRegistry, ctx: &TxContext): LegProof {
    let asset = type_name::with_defining_ids<T>();
    assert!(!regulated_registry::is_regulated(regulated, asset), ELegAssetRegulated);
    LegProof { asset, addr: ctx.sender(), regulated: false }
}

// === Inflow<T>: deposit envelope (hot potato, no abilities; the balance field
// is private and unreachable by callers) ===

/// adapter: Q4 adopted — a regulated deposit records the TypeName of the adapter
/// witness that constructed it (Some), an open deposit is None; consume_inflow
/// asserts against the consumer's witness (8406), guaranteeing that the
/// TokenUnwrapped.adapter event attribution matches the adapter that actually
/// executes the operation.
public struct Inflow<phantom T> {
    balance: Balance<T>,
    regulated: bool,
    adapter: Option<TypeName>,
}

/// Open-leg deposit: not-registered assertion, then the bare Coin is enveloped.
/// ≡ the ADP-M2 gate of old deposit_unrestricted (the is_regulated branch of the
///   two asserts at deepbook_adapter.move:317-328; the C != T branch is absorbed
///   structurally — in the unified world there is no "unrestricted path for T"
///   to speak of: a regulated asset always hits 8401 in this function).
public fun inflow_from_coin<T>(regulated: &RegulatedAssetRegistry, coin: Coin<T>): Inflow<T> {
    assert!(
        !regulated_registry::is_regulated(regulated, type_name::with_defining_ids<T>()),
        EInflowAssetRegulated,
    );
    Inflow { balance: coin.into_balance(), regulated: false, adapter: option::none() }
}

/// Regulated-leg deposit: full to_coin gate (witness authorization 5005 → KYC
/// 3000 → freeze 5000 → lockup table 5004 → gross ledger debit → TokenUnwrapped
/// event), output enveloped.
/// ≡ old unwrap_token (clmm_adapter.move:705-719 / dlmm_adapter.move same name)
///   / restricted_to_coin (deepbook_adapter.move:174-197) — the function body is
///   line-identical, only the last line changes from "return Coin" to "envelope
///   the Coin".
/// public(package): the witness-generic version can only be driven by same-package
/// adapter modules with a genuine witness; each adapter exposes a public
/// same-name shell (sketch §B.0). Witness granularity and the Guardian's
/// authorize_adapter<T, W> authorization granularity are unchanged (ADR-016 §7.1).
/// No zero-value guard: single-sided range liquidity legitimately needs a
/// zero-value deposit leg (old unwrap_token likewise had no guard).
public(package) fun inflow_from_token<T, W: drop>(
    witness: W,
    token: Token<T>,
    policy: &TokenPolicy<T>,
    registry: &ComplianceRegistry<T>,
    regulated: &RegulatedAssetRegistry,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    clock: &Clock,
    ctx: &mut TxContext,
): Inflow<T> {
    let adapter = type_name::with_defining_ids<W>();
    let (coin, mut request) = token::to_coin(token, ctx);
    rules::verify_to_coin(witness, policy, registry, regulated, ledger, kyc, &mut request, clock, ctx);
    let (_action, _amount, _sender, _recipient) = token::confirm_request(policy, request, ctx);
    Inflow { balance: coin.into_balance(), regulated: true, adapter: option::some(adapter) }
}

/// Consume the deposit envelope (callable only by same-package operation
/// functions): Q4 binding assertion, then the Balance is taken out.
/// Returns (balance, regulated) — regulated feeds event fields such as
/// ManagerDeposited.restricted.
/// This is the only unpacking path for Inflow; the Balance exists only
/// transiently inside adapter function stacks (INV-8 domain ①).
public(package) fun consume_inflow<T, W: drop>(_witness: W, flow: Inflow<T>): (Balance<T>, bool) {
    let Inflow { balance, regulated, adapter } = flow;
    if (adapter.is_some()) {
        assert!(
            adapter.borrow() == &type_name::with_defining_ids<W>(),
            EInflowAdapterMismatch,
        );
    };
    (balance, regulated)
}

/// Envelope face value (operation-function / SDK pre-check, read-only).
public fun inflow_value<T>(flow: &Inflow<T>): u64 { flow.balance.value() }

/// Whether the envelope is a regulated deposit (read-only).
public fun inflow_regulated<T>(flow: &Inflow<T>): bool { flow.regulated }

// === Outflow<T>: withdrawal envelope (hot potato, no abilities; constructible
// only by same-package adapters) ===

public struct Outflow<phantom T> {
    balance: Balance<T>,
}

/// Construct a withdrawal envelope (callable only by same-package operation
/// functions; no external construction path exists).
public(package) fun new_outflow<T>(balance: Balance<T>): Outflow<T> {
    Outflow { balance }
}

/// Withdrawal face value (for subsequent PTB steps / SDK assertions, read-only).
public fun outflow_value<T>(out: &Outflow<T>): u64 { out.balance.value() }

/// Regulated-leg withdrawal: full from_coin gate (KYC 3000 → freeze 5000 →
/// ledger re-credit → TokenWrapped event) → token.keep(ctx) lands only on the
/// sender (INV-7/INV-16). Zero value is destroyed directly.
/// ≡ old rewrap_coin (clmm_adapter.move:723-741, including the zero-value branch
///   at :732-735) / restricted_to_token_keep (deepbook_adapter.move:201-215; the
///   old deepbook version had no zero-value branch — this function takes the
///   union of both guards: zero value destroys more and accounts less, semantics
///   unchanged, less event noise).
public fun outflow_to_token<T>(
    out: Outflow<T>,
    policy: &TokenPolicy<T>,
    registry: &ComplianceRegistry<T>,
    ledger: &mut RightsLedger<T>,
    kyc: &KycRegistry,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let Outflow { balance } = out;
    if (balance.value() == 0) {
        balance.destroy_zero();
        return
    };
    let (token, mut request) = token::from_coin(coin::from_balance(balance, ctx), ctx);
    rules::verify_from_coin(policy, registry, ledger, kyc, &mut request, clock, ctx);
    let (_action, _amount, _sender, _recipient) = token::confirm_request(policy, request, ctx);
    token.keep(ctx) // INV-16: lands only on sender, no recipient parameter
}

/// Open-leg withdrawal: not-registered assertion → transfer to ctx.sender()
/// (zero value destroyed).
/// ≡ old send_or_destroy (clmm_adapter.move:753-763 / dlmm_adapter.move:857-870)
///   — the assertion, zero-value branch, self_transfer and the deferred
///   code-standard note (switch to coin::send_funds once test_scenario supports
///   address-balance assertions) are preserved verbatim.
/// INV-16: lands only on sender, no recipient parameter; the hot potato is
/// composable but cannot be re-routed (ADR-016 §7.2).
#[allow(lint(self_transfer))]
public fun outflow_to_coin<T>(
    out: Outflow<T>,
    regulated: &RegulatedAssetRegistry,
    ctx: &mut TxContext,
) {
    assert!(
        !regulated_registry::is_regulated(regulated, type_name::with_defining_ids<T>()),
        EOutflowAssetRegulated,
    );
    let Outflow { balance } = out;
    if (balance.value() == 0) {
        balance.destroy_zero();
    } else {
        transfer::public_transfer(coin::from_balance(balance, ctx), ctx.sender());
    };
}

// === assert_legs: the mandatory coverage assertion at the head of every unified
// operation function (the body of the H-A1 fix) ===

/// Both leg proofs must match the generic type arguments leg by leg (not the
/// caller's declaration), and both must have been constructed by this
/// transaction's sender within the same tx (guaranteed by drop-only).
/// "Omitting the other side's check" turns from silent pass into a hard abort here.
/// Takes references rather than values: the operation function owns the proofs
/// (implicitly destroyed via drop); the assertion is read-only.
/// public(package): only same-package operation functions call this (no external
/// call has meaning; shrinks the audit surface).
public(package) fun assert_legs<A, B>(proof_a: &LegProof, proof_b: &LegProof, ctx: &TxContext) {
    let sender = ctx.sender();
    assert!(proof_a.asset == type_name::with_defining_ids<A>(), ELegAssetMismatch);
    assert!(proof_b.asset == type_name::with_defining_ids<B>(), ELegAssetMismatch);
    assert!(proof_a.addr == sender, ELegAddrMismatch);
    assert!(proof_b.addr == sender, ELegAddrMismatch);
}

/// Whether the proof is a regulated leg (for operation functions to fill events'
/// restricted field, read-only).
public(package) fun proof_regulated(proof: &LegProof): bool { proof.regulated }
