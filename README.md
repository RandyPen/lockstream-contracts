# Lockstream — Move Contracts

Compliant DeFi on Sui: on-chain securities-token **issuance → IPO/offering →
dividends → regulated DeFi trading**, with KYC and transfer compliance enforced
at the protocol level rather than bolted on off-chain.

This directory holds the entire on-chain surface. The two production packages
each ship a deep, module-by-module README; this file is the map that ties them
together and points reviewers at the right place to start.

## What problem this solves

A real-world security can't trade like a meme coin: every holder must be
KYC-cleared for the right jurisdiction and investor class, frozen accounts must
be enforceable, and lock-ups / dividend rights must follow the asset. Lockstream
makes those rules **inseparable from the token** — a regulated asset lives as a
Sui `Token` whose every transfer runs a `TokenPolicy` rule that checks KYC on
both ends, the freeze table, the lock-up table, and writes an authoritative
holder register. The same asset can step out to `Coin` form to trade on external
DeFi venues, but only through audited adapters that re-prove compliance on the
way in and out.

## Package map

| Package | Phase | Role | README |
|---|---|---|---|
| [`lockstream`](./lockstream) | Phase 1 — core | Issuance factory, KYC SBT registry, transfer-compliance rules, IPO/offering, dividends, and the mirror holder ledger. Zero external dependencies. | [lockstream/README.md](./lockstream/README.md) |
| [`lockstream_adapters`](./lockstream_adapters) | Phase 2 — DeFi | Adapters that let a regulated asset enter DeepBook (order book), Cetus CLMM and Cetus DLMM while re-proving KYC/freeze/lock-up on every leg. Unified `<A, B>` interface (ADR-016). | [lockstream_adapters/README.md](./lockstream_adapters/README.md) |
| [`asset_template`](./asset_template) | tooling | A one-module package compiled once to bytecode, then patched in the browser to mint a brand-new regulated asset with a unique type — no per-asset source or recompile. | [asset_template/README.md](./asset_template/README.md) |

> `lockstream_adapters` depends on `lockstream` only through its **public**
> interface, and `lockstream` is unaware of it. The Phase-1 audit surface (211
> tests, no external dependencies) stays frozen while all three external DeFi
> dependencies and their edition mismatches are isolated in Phase 2.

## Build & test

Each package is a standalone Sui Move package. From this directory:

```bash
# Phase 1 core — no external deps
cd lockstream && sui move build && sui move test            # 211 tests, all passing

# Phase 2 adapters — pins DeepBook + Cetus CLMM/DLMM deps
cd lockstream_adapters && sui move build && sui move test   # 85 tests, all passing

# Browser-patchable template — compiled once, then patched (see its README)
cd asset_template && sui move build
```

The DLMM adapter's forward path is verified by testnet integration rather than
local unit tests (the upstream interface package has no executable bodies — see
[`lockstream_adapters/README.md`](./lockstream_adapters/README.md) and
`docs/testnet-plan.md`).

## Architecture highlights (for reviewers)

- **Compliance is the transfer, not a wrapper.** `rules::verify_transfer`
  approves a Sui `TokenPolicy` action *and* writes the holder register in the
  same atomic call — there is no path that moves value without updating the
  authoritative ledger. (`lockstream`, §3 / §11.2)
- **One compliance hub per asset.** `compliance_registry` seals the four caps
  (Treasury / DenyCap / TokenPolicyCap / Metadata), the role ACL
  (Issuer / KycAdmin / Guardian), the per-asset requirement, the freeze table,
  the lock-up table, the global pause, and the adapter-witness allow-list.
- **KYC as soulbound credential + authoritative registry.** A 6-step,
  fail-closed eligibility check (entry → revoked → expired → jurisdiction
  blocked → jurisdiction allowed → investor class) gates every mint, transfer,
  subscription and dividend claim. (`kyc`, §5)
- **DeFi without losing the leash.** Every adapter operation proves *both* legs
  of a pair are compliant (closing the H-A1 bypass from the first audit), moves
  funds through hot-potato `Inflow`/`Outflow` envelopes that can only be
  unloaded back to the sender, and a regulated asset can never leave the system
  as a bare `Coin`. (`lockstream_adapters`, ADR-016)
- **Mint an asset with no per-asset code.** `asset_template` is patched at the
  bytecode level (`updateConstants` + `update_identifiers`) so each published
  asset gets a unique OTW type while reusing one audited template.

## Where to read more

- **Design source of truth:** `docs/technical-design.md` (sections §3–§12) and
  `docs/decisions.md` (ADRs).
- **Security:** `docs/security-audit-2026-06-11.md` and
  `docs/security-reaudit-2026-06-11.md`.
- **Unified adapter interface:** `docs/adr-016-unified-adapter-interface.md` and
  its implementation sketch.
- **Deployment:** `docs/testnet-deployment.md` (addresses also live in
  `app/src/config/deployment.ts`, the single source of truth).
- **Per-package detail:** each package README documents every module, its design
  section, the full error-code map, and the test breakdown.
</content>
</invoke>
