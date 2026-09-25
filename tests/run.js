'use strict';
// node tests/run.js
//
// The independent reference here is the DNS itself. A DS record is computed by
// the zone operator from the real key and published by the parent, so when this
// library's key tag AND its SHA-256 digest match the published DS, the base64
// decoding, RDATA assembly and wire-format owner name are all correct byte for
// byte. tests/fixtures.json holds real DoH responses captured on the date in the
// file - regression fixtures, not a live check. `node tests/live.js` hits the
// real resolvers.

const path = require('path');
const assert = require('assert');
const crypto = require('crypto');
const d = require(path.join(__dirname, '..', 'dnssec-check.js'));
const FX = require(path.join(__dirname, 'fixtures.json'));

let passed = 0;
const failures = [];
const pending = [];

function check(label, fn) {
  try {
    const r = fn();
    if (r && typeof r.then === 'function') {
      pending.push(r.then(() => { passed++; },
        (e) => { failures.push(`${label}\n    ${e.message.split('\n').join('\n    ')}`); }));
      return;
    }
    passed++;
  } catch (e) {
    failures.push(`${label}\n    ${e.message.split('\n').join('\n    ')}`);
  }
}

// A fetch that answers from the captured fixtures, keyed exactly as captured.
function fixtureFetch(url) {
  const u = new URL(url);
  const res = u.hostname === 'dns.google' ? 'google' : 'cloudflare';
  const key = [res, u.searchParams.get('name'), u.searchParams.get('type'),
               u.searchParams.get('cd') === '1' ? 'cd' : ''].join('|');
  const body = FX.responses[key];
  if (!body) { return Promise.reject(new Error('no fixture for ' + key)); }
  return Promise.resolve({ ok: true, json: () => Promise.resolve(body) });
}

function answers(dom, type, cd) {
  const r = FX.responses[`google|${dom}|${type}|${cd ? 'cd' : ''}`];
  return (r.Answer || []).filter((a) => a.type === (type === 'DS' ? 43 : 48)).map((a) => a.data);
}

const HASH = { 1: 'sha1', 2: 'sha256', 4: 'sha384' };

// ---------------------------------------------------------------------------
// 1. Key tags and DS digests against what real zone operators published
// ---------------------------------------------------------------------------
const HEALTHY = ['cloudflare.com', 'ietf.org', 'isc.org', 'nic.cz'];

for (const dom of HEALTHY) {
  const ds = answers(dom, 'DS', false).map(d.parseDs);
  const keys = answers(dom, 'DNSKEY', true).map(d.parseDnskey);

  check(`${dom}: fixture has a DS and keys`, () => {
    assert.ok(ds.length >= 1, 'no DS in fixture');
    assert.ok(keys.length >= 1, 'no DNSKEY in fixture');
  });

  check(`${dom}: computed key tag matches the published DS`, () => {
    const m = d.matchDs(ds, keys);
    assert.ok(m.every((x) => x.matched), JSON.stringify(m.map((x) => x.ds.keyTag)));
  });

  check(`${dom}: DS points at the key-signing key`, () => {
    for (const m of d.matchDs(ds, keys)) { assert.strictEqual(m.key.isKsk, true); }
  });

  check(`${dom}: SHA digest over owner+RDATA matches the published DS byte for byte`, () => {
    for (const m of d.matchDs(ds, keys)) {
      const alg = HASH[m.ds.digestType];
      assert.ok(alg, 'unexpected digest type ' + m.ds.digestType);
      const got = crypto.createHash(alg).update(Buffer.from(d.dsDigestInput(dom, m.key))).digest('hex');
      assert.strictEqual(got, m.ds.digest);
    }
  });
}

check('dnssec-failed.org: its DS points at a key the zone does not publish', () => {
  const ds = answers('dnssec-failed.org', 'DS', false).map(d.parseDs);
  const keys = answers('dnssec-failed.org', 'DNSKEY', true).map(d.parseDnskey);
  assert.ok(ds.length && keys.length, 'fixture should have both');
  assert.ok(d.matchDs(ds, keys).every((m) => !m.matched));
});

check("Google's own resolver reaches the same diagnosis (Extended DNS Error 9)", () => {
  // RFC 8914 EDE 9 = "DNSKEY Missing": no key-signing key matches the DS. That
  // is the resolver independently agreeing with the key-tag comparison above.
  const r = FX.responses['google|dnssec-failed.org|A|'];
  const ede = r.extended_dns_errors || [];
  assert.ok(ede.some((e) => e.info_code === 9), JSON.stringify(ede));
});

check('DNSKEY is only visible for a broken zone when validation is off', () => {
  // The whole reason gather() asks for DNSKEY with cd=1.
  const on = FX.responses['google|dnssec-failed.org|A|'];
  assert.strictEqual(on.Status, 2, 'expected SERVFAIL with validation on');
  assert.ok(answers('dnssec-failed.org', 'DNSKEY', true).length > 0);
});

// ---------------------------------------------------------------------------
// 2. check() end to end, over the captured responses
// ---------------------------------------------------------------------------
const EXPECT = {
  'cloudflare.com': 'signed-valid',
  'ietf.org': 'signed-valid',
  'isc.org': 'signed-valid',
  'nic.cz': 'signed-valid',
  'google.com': 'unsigned',
  'dnssec-failed.org': 'broken'
};

for (const [dom, want] of Object.entries(EXPECT)) {
  check(`check(${dom}) -> ${want}`, () =>
    d.check(dom, { fetch: fixtureFetch }).then((r) => {
      assert.strictEqual(r.verdict, want, r.title);
    }));
}

check('the broken verdict names the stale DS key tag and the real ones', () =>
  d.check('dnssec-failed.org', { fetch: fixtureFetch }).then((r) => {
    const text = r.lines.join(' ');
    assert.ok(/42069/.test(text), text);
    assert.ok(/32784/.test(text) && /50719/.test(text), text);
  }));

check('a URL is accepted and cleaned to its host', () =>
  d.check('https://www.isc.org/about/?x=1', { fetch: (u) => fixtureFetch(u.replace('www.isc.org', 'isc.org')) })
    .then((r) => { assert.strictEqual(r.domain, 'www.isc.org'); }));

// ---------------------------------------------------------------------------
// 3. decide(): every branch, from synthetic state
// ---------------------------------------------------------------------------
const K = d.parseDnskey('257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==');
const DS_OK = { keyTag: K.keyTag, algorithm: 13, digestType: 2, digest: 'x' };
const DS_STALE = { keyTag: (K.keyTag + 1) & 0xFFFF, algorithm: 13, digestType: 2, digest: 'x' };

const BRANCHES = [
  ['broken',               { servfail: true, worksWithCd: true, ds: [DS_OK], keys: [K] }],
  ['not-resolving',        { servfail: true, worksWithCd: false }],
  ['ds-without-keys',      { ds: [DS_OK], keys: [] }],
  ['signed-valid',         { ds: [DS_OK], keys: [K], ad: true }],
  ['ds-mismatch',          { ds: [DS_STALE], keys: [K], ad: false }],
  ['signed-not-validated', { ds: [DS_OK], keys: [K], ad: false }],
  ['keys-without-ds',      { ds: [], keys: [K] }],
  ['unsigned',             { ds: [], keys: [] }]
];

for (const [want, st] of BRANCHES) {
  check(`decide -> ${want}`, () => {
    const v = d.decide(st);
    assert.strictEqual(v.verdict, want);
    assert.ok(v.title && v.lines.length, 'verdict must explain itself');
  });
}

check('the AD flag is trusted over a key-tag mismatch', () => {
  // A resolver that validated the chain has done the real work; a 16-bit tag
  // comparison should not overrule it.
  assert.strictEqual(d.decide({ ds: [DS_STALE], keys: [K], ad: true }).verdict, 'signed-valid');
});

check('broken without a mismatch does not invent a key-tag explanation', () => {
  const v = d.decide({ servfail: true, worksWithCd: true, ds: [DS_OK], keys: [K] });
  assert.ok(!/was not updated/.test(v.lines.join(' ')));
});

// ---------------------------------------------------------------------------
// 4. Parsing
// ---------------------------------------------------------------------------
check('parseDs joins a digest split across chunks', () => {
  const p = d.parseDs('2371 13 2 32996839A6D808AF E3EB4A79');
  assert.strictEqual(p.keyTag, 2371);
  assert.strictEqual(p.digest, '32996839a6d808afe3eb4a79');
});

check('parseDnskey reads the SEP and REVOKE bits', () => {
  assert.strictEqual(d.parseDnskey('257 3 13 AAAA').isKsk, true);
  assert.strictEqual(d.parseDnskey('256 3 13 AAAA').isKsk, false);
  assert.strictEqual(d.parseDnskey('385 3 13 AAAA').revoked, true);
});

check('a key split across chunks gives the same key tag as the joined form', () => {
  const joined = d.parseDnskey('257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==');
  const split = d.parseDnskey('257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0d xCjjnopKl+GqJxpVXckHAeF+KkxLbxILf DLUT0rAK9iUzy1L53eKGQ==');
  assert.strictEqual(split.keyTag, joined.keyTag);
});

check('keyTag returns null for RSAMD5 and for an undecodable key', () => {
  assert.strictEqual(d.keyTag({ flags: 257, protocol: 3, algorithm: 1, publicKey: 'AAAA' }), null);
  assert.strictEqual(d.keyTag({ flags: 257, protocol: 3, algorithm: 13, publicKey: '!!!' }), null);
});

check('malformed records parse to null rather than throwing', () => {
  assert.strictEqual(d.parseDs('2371 13'), null);
  assert.strictEqual(d.parseDnskey('257 3'), null);
});

check('nameToWire is lowercase, length-prefixed and root-terminated', () => {
  assert.deepStrictEqual(d.nameToWire('Ab.C.'), [2, 97, 98, 1, 99, 0]);
});

// ---------------------------------------------------------------------------
// 5. Input handling and failure
// ---------------------------------------------------------------------------
check('cleanDomain strips scheme, credentials, path, query, port and trailing dot', () => {
  assert.strictEqual(d.cleanDomain('HTTPS://user@Example.COM:8443/a?b#c'), 'example.com');
  assert.strictEqual(d.cleanDomain('example.com.'), 'example.com');
});

check('junk is rejected, not queried', () =>
  d.check('not a domain', { fetch: () => { throw new Error('should not be called'); } })
    .then(() => { throw new Error('should have rejected'); }, (e) => {
      assert.ok(/not a domain/.test(e.message));
    }));

check('when every lookup fails the verdict is no-answer, not unsigned', () =>
  d.check('example.com', { fetch: () => Promise.reject(new Error('offline')) }).then((r) => {
    assert.strictEqual(r.verdict, 'no-answer');
  }));

check('a weak algorithm and a SHA-1 DS digest are reported', () => {
  const weakKey = d.parseDnskey('257 3 5 AwEAAb');
  const body = {
    A: { Status: 0, AD: false },
    DS: { Status: 0, Answer: [{ type: 43, data: `${weakKey.keyTag} 5 1 abcdef` }] },
    DNSKEY: { Status: 0, Answer: [{ type: 48, data: '257 3 5 AwEAAb' }] }
  };
  const f = (url) => {
    const t = new URL(url).searchParams.get('type');
    return Promise.resolve({ ok: true, json: () => Promise.resolve(body[t]) });
  };
  return d.check('weak.example', { fetch: f }).then((r) => {
    assert.ok(r.weak.some((w) => /RSASHA1/.test(w)), JSON.stringify(r.weak));
    assert.ok(r.weak.some((w) => /SHA-1/.test(w)), JSON.stringify(r.weak));
  });
});

// ---------------------------------------------------------------------------
Promise.all(pending).then(() => {
  console.log(`${passed} passed, ${failures.length} failed`);
  if (failures.length) {
    console.log('');
    for (const f of failures) { console.log('  FAIL  ' + f); }
    process.exit(1);
  }
});
