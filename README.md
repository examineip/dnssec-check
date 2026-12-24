# dnssec-check

Tell **signed**, **unsigned** and **broken** DNSSEC apart — and when it is broken, show which
DS record points at a key the zone does not publish.

Broken DNSSEC is worse than none. A domain with a bad chain is not merely unprotected: every
validating resolver — Google, Cloudflare, Quad9, a lot of ISPs — returns SERVFAIL for it, so
for a large share of the internet it simply stops existing. From the outside it looks exactly
like the domain being down.

One file, no dependencies. Works in Node 18+ and the browser, over DNS-over-HTTPS.

```js
const dnssec = require('./dnssec-check');

await dnssec.check('dnssec-failed.org');
// {
//   verdict: 'broken',
//   title:   'DNSSEC validation is failing.',
//   lines: [
//     'Validating resolvers return SERVFAIL for this domain, but the same query succeeds
//      when validation is switched off. DNSSEC is the reason, not the nameservers.',
//     ...,
//     "The parent's DS record points at key tag 42069, but the zone publishes key tag
//      32784, 50719. The DS was not updated when the key changed."
//   ],
//   ...
// }
```

## How "broken" is told apart from "down"

The same lookup is made twice: once normally, once with `cd=1` (checking disabled).

| normal | `cd=1` | meaning |
|---|---|---|
| SERVFAIL | answers | **DNSSEC is what is breaking it** — the only combination that proves it |
| SERVFAIL | SERVFAIL | a DNS problem, not a DNSSEC one |

Then it goes one step further than a SERVFAIL test can. It computes the **RFC 4034 key tag**
of every key the zone publishes and matches each DS record at the parent against them. When
none match, the reason is no longer a guess: the DS was left pointing at a key that has since
been rotated away.

The DNSKEY lookup is deliberately made with validation **off**. For a broken zone the resolver
SERVFAILs the key lookup too, so with validation on you see no keys at all — which hides exactly
the evidence that says what broke.

## Verdicts

| verdict | meaning |
|---|---|
| `signed-valid` | DS at the parent, matching key in the zone, and a resolver set the authenticated-data flag. |
| `unsigned` | No DS, no keys. The normal state for most of the internet — **not a fault**. |
| `broken` | SERVFAIL that goes away with validation off. Unreachable for validating resolvers. |
| `ds-mismatch` | DS and keys both present but no DS matches any key, and nothing validated. |
| `ds-without-keys` | The parent vouches for a key the zone does not publish at all. |
| `keys-without-ds` | The zone is signed but the parent has no DS, so the signing does no work. |
| `signed-not-validated` | Records exist and match, but no resolver set the authenticated flag. |
| `not-resolving` | Fails even with validation off — a DNS problem, not DNSSEC. |
| `no-answer` | Neither resolver answered; nothing can be concluded. |

`weak` lists deprecated choices (RFC 8624): SHA-1-era signing algorithms such as RSASHA1, and
SHA-1 DS digests.

When a resolver has set the authenticated-data flag, that wins over a key-tag mismatch. The key
tag is a 16-bit checksum and can collide; a resolver that validated the whole chain has done the
real work.

## API

| call | returns |
|---|---|
| `check(domain, opts)` | Promise of the full result. Accepts a URL and cleans it to a host. |
| `decide(state)` | The verdict from gathered state. Pure — no network. |
| `gather(domain, opts)` | Promise of the raw state from the five DoH lookups. |
| `parseDs(data)` / `parseDnskey(data)` | Presentation-format records to objects; DNSKEY includes its key tag. |
| `keyTag(key)` | RFC 4034 Appendix B key tag. `null` for RSAMD5 or an undecodable key. |
| `matchDs(ds, keys)` | Pairs each DS with the key it points at (tag *and* algorithm). |
| `dsDigestInput(owner, key)` | The exact bytes a DS digest is computed over, for you to hash. |

`opts.fetch` replaces the global `fetch`; `opts.resolvers` replaces the two DoH endpoints.
Only Google and Cloudflare serve DoH JSON with an open CORS header, so those are the defaults —
most other public resolvers do not work from a web page at all.

## Tests

```
node tests/run.js      # 47 checks, offline
node tests/live.js     # the real resolvers - not run in CI
```

The independent reference is the DNS itself. A DS record is computed by the zone operator from
the real key and published by the parent. For cloudflare.com, ietf.org, isc.org and nic.cz, the
suite checks that this library's key tag **and its SHA-256 digest** match the published DS byte
for byte — which confirms the base64 decoding, the RDATA assembly and the wire-format owner name
together.

`tests/fixtures.json` holds real DoH responses **captured on the date recorded in the file**.
They are regression fixtures, not a live check: zones rotate keys, and a fixture that matched
last month says nothing about today. `tests/live.js` exists for that, and stays out of CI so CI
never depends on the network or on third-party zones staying as they are.

For dnssec-failed.org there is a second, independent confirmation: Google's resolver attaches
Extended DNS Error 9, *"no SEP matching the DS found"* — the resolver reaching the same
diagnosis as the key-tag comparison.

The suite was also checked against deliberately broken versions of the library — a swapped
key-tag byte order, SERVFAIL never detected, DNSKEY fetched with validation on — and fails on
each.

## Live version

**https://tools.examineip.com/dnssec-checker/**

## Licence

MIT
