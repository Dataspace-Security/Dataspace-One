# Editions

How the product is sold as three editions on top of the existing plans. The products are
DLP, Patcher and Vulnerability; an edition is a named bundle of them.

PRD item 47 (commits b5a7eb4f, 11bb58fa; migration 0594).

## Status

| Status | Items |
| --- | --- |
| Shipped | 3 |
| Partial | 1 |
| Not started | 0 |

## Shipped

### `[x]` Three editions

| Edition | Products | List price per endpoint per month |
|---|---|---|
| DLP | DLP | ₹90 |
| Patch & Vulnerability | Patcher, Vulnerability | ₹75 |
| Unified | DLP, Patcher, Vulnerability | ₹150 |

Unified is priced below the sum of its parts. Prices are the list prices in
`internal/server/billing/editions.go`; your contract may differ.

### `[x]` Vulnerability is its own product
Vulnerability has its own product key and prices, and a version-2 licence may grant it on
its own.

### `[x]` Licences name the edition
A version-2 licence can carry its edition, and is refused if it lacks a product grant the
edition needs. The billing page shows the editions; the platform operator's pricing tab
shows them too. The Unified edition is shown per workspace behind the `unified_edition`
feature flag.

## Partial

### `[~]` Choosing an edition does not yet change entitlements
Entitlements and invoices are still per product and feature: picking an edition does not
switch them automatically. Unified's three cross-module features (unified risk,
sensitive-first patching, exposure-aware incidents) are named in the catalogue but are not
built as behaviour.

## Where in the console

**Settings › Billing & plan** (`/billing`).

## API

`GET /api/v1/billing/editions`; the platform operator's `GET /api/v1/platform/editions`.

## Related

- [14-plans-and-billing.md](14-plans-and-billing.md)
- [11-platform-deployment.md](11-platform-deployment.md): licences.
