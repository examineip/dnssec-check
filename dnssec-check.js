/*!
 * dnssec-check — tell signed, unsigned and BROKEN DNSSEC apart over DNS-over-HTTPS,
 * and when it is broken, show which DS record points at a key the zone does not publish.
 * Works in Node 18+ (require) and the browser (window.dnssecCheck). No dependencies.
 * MIT licence — https://github.com/examineip/dnssec-check
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.dnssecCheck = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /* Only these two public resolvers serve DoH JSON with an open CORS header,
     so only these two work from a web page. Node can use either. */
  var RESOLVERS = {
    google: 'https://dns.google/resolve',
    cloudflare: 'https://cloudflare-dns.com/dns-query'
  };

  var TYPE_DS = 43;
  var TYPE_DNSKEY = 48;
  var STATUS_NOERROR = 0;
  var STATUS_SERVFAIL = 2;

  var ALGORITHMS = {
    1: 'RSAMD5', 3: 'DSA', 5: 'RSASHA1', 6: 'DSA-NSEC3-SHA1',
    7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256', 10: 'RSASHA512', 12: 'ECC-GOST',
    13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384', 15: 'Ed25519', 16: 'Ed448'
  };

  /* RFC 8624: MUST NOT sign with these. */
  var WEAK_ALGORITHMS = { 1: true, 3: true, 5: true, 6: true, 7: true, 12: true };

  var DIGESTS = { 1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384' };

  /* RFC 8624: SHA-1 DS digests MUST NOT be used for new delegations. */
  var WEAK_DIGESTS = { 1: true };

  function algorithmName(n) {
    return ALGORITHMS[n] ? ALGORITHMS[n] + ' (' + n + ')' : 'algorithm ' + n;
  }

  /* ---------- base64, without Buffer or atob, so it behaves the same everywhere ---------- */
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

  function base64ToBytes(s) {
    s = String(s).replace(/\s+/g, '').replace(/=+$/, '');
    var out = [];
    var buf = 0, bits = 0;
    for (var i = 0; i < s.length; i++) {
      var v = B64.indexOf(s.charAt(i));
      if (v < 0) { return null; }
      buf = (buf << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((buf >> bits) & 0xFF);
      }
    }
    return out;
  }

  /**
   * Parse a DS record's presentation data: "keytag algorithm digesttype digest".
   * The digest may be split across several whitespace-separated chunks.
   */
  function parseDs(data) {
    var p = String(data).trim().split(/\s+/);
    if (p.length < 4) { return null; }
    return {
      keyTag: Number(p[0]),
      algorithm: Number(p[1]),
      digestType: Number(p[2]),
      digest: p.slice(3).join('').toLowerCase()
    };
  }

  /**
   * Parse a DNSKEY record's presentation data: "flags protocol algorithm key".
   * Adds the RFC 4034 key tag, so a DS record can be matched to it.
   */
  function parseDnskey(data) {
    var p = String(data).trim().split(/\s+/);
    if (p.length < 4) { return null; }
    var key = {
      flags: Number(p[0]),
      protocol: Number(p[1]),
      algorithm: Number(p[2]),
      publicKey: p.slice(3).join('')
    };
    /* bit 7 of the flags (value 1) is SEP: the key-signing key a DS points at */
    key.isKsk = (key.flags & 1) === 1;
    key.revoked = (key.flags & 128) === 128;
    key.keyTag = keyTag(key);
    return key;
  }

  /**
   * The DNSKEY RDATA in wire format: flags (2 bytes), protocol, algorithm,
   * then the decoded public key. This is what both the key tag and the DS
   * digest are computed over.
   */
  function dnskeyRdata(key) {
    var pk = base64ToBytes(key.publicKey);
    if (pk === null) { return null; }
    return [(key.flags >> 8) & 0xFF, key.flags & 0xFF, key.protocol & 0xFF, key.algorithm & 0xFF]
      .concat(pk);
  }

  /**
   * RFC 4034 Appendix B key tag. Returns null for algorithm 1 (RSAMD5), which
   * uses a different, obsolete method, and for an undecodable key.
   */
  function keyTag(key) {
    if (key.algorithm === 1) { return null; }
    var rd = dnskeyRdata(key);
    if (rd === null) { return null; }
    var ac = 0;
    for (var i = 0; i < rd.length; i++) {
      ac += (i & 1) ? rd[i] : rd[i] << 8;
    }
    ac += (ac >> 16) & 0xFFFF;
    return ac & 0xFFFF;
  }

  /** A domain name in DNS wire format, lowercased (RFC 4034 canonical form). */
  function nameToWire(name) {
    var out = [];
    var labels = String(name).toLowerCase().replace(/\.$/, '').split('.');
    for (var i = 0; i < labels.length; i++) {
      var l = labels[i];
      if (l === '') { continue; }
      out.push(l.length);
      for (var j = 0; j < l.length; j++) { out.push(l.charCodeAt(j) & 0xFF); }
    }
    out.push(0);
    return out;
  }

  /**
   * The bytes a DS digest is computed over: owner name in wire format followed
   * by the DNSKEY RDATA. Hash these with the DS record's digest type and compare
   * to its digest. Left to the caller so the library stays synchronous and free
   * of crypto dependencies.
   */
  function dsDigestInput(owner, key) {
    var rd = dnskeyRdata(key);
    if (rd === null) { return null; }
    return nameToWire(owner).concat(rd);
  }

  /**
   * Pair every DS record with the key it points at. A DS matches a DNSKEY when
   * the key tag AND the algorithm agree. The key tag is only a 16-bit checksum,
   * so on its own it can collide; the algorithm narrows it, and a caller who
   * needs certainty verifies the digest with dsDigestInput().
   */
  function matchDs(ds, keys) {
    return ds.map(function (d) {
      var hit = null;
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (k.keyTag === d.keyTag) {
          if (k.algorithm === d.algorithm) { hit = k; break; }
        }
      }
      return { ds: d, key: hit, matched: hit !== null };
    });
  }

  /**
   * The verdict, from the gathered state. Pure: no network, so every branch is
   * testable on its own.
   *
   * state: { servfail, worksWithCd, ad, ds: [...], keys: [...] }
   * returns { verdict, title, lines, matches }
   */
  function decide(st) {
    var ds = st.ds || [];
    var keys = st.keys || [];
    var matches = matchDs(ds, keys);
    var anyMatch = matches.some(function (m) { return m.matched; });

    function tags(list) {
      return list.map(function (x) { return x.keyTag; }).join(', ');
    }

    /* SERVFAIL normally, but fine with validation disabled: the only
       combination that proves DNSSEC itself is what is breaking the domain. */
    if (st.servfail) {
      if (st.worksWithCd) {
        var lines = [
          'Validating resolvers return SERVFAIL for this domain, but the same query succeeds ' +
          'when validation is switched off. DNSSEC is the reason, not the nameservers.',
          'Anyone behind a validating resolver - Google, Cloudflare, Quad9, many ISPs - cannot ' +
          'reach this domain at all.'
        ];
        if (ds.length && keys.length && !anyMatch) {
          lines.push('The parent\'s DS record points at key tag ' + tags(ds) +
                     ', but the zone publishes key tag ' + tags(keys) +
                     '. The DS was not updated when the key changed.');
        }
        return { verdict: 'broken', title: 'DNSSEC validation is failing.', lines: lines, matches: matches };
      }
      return {
        verdict: 'not-resolving',
        title: 'The domain did not resolve.',
        lines: ['The query failed even with validation switched off, so this is a DNS problem ' +
                'rather than a DNSSEC one.'],
        matches: matches
      };
    }

    if (ds.length) {
      if (!keys.length) {
        return {
          verdict: 'ds-without-keys',
          title: 'The parent vouches for a key this zone does not publish.',
          lines: ['A DS record exists at the parent, but the zone returned no DNSKEY at all, ' +
                  'so the chain cannot complete.'],
          matches: matches
        };
      }
      if (st.ad) {
        return {
          verdict: 'signed-valid',
          title: 'DNSSEC is configured correctly.',
          lines: ['A DS record at the parent, a matching key in the zone, and a resolver ' +
                  'validated the chain.',
                  'Answers for this domain cannot be forged without the private key.'],
          matches: matches
        };
      }
      if (!anyMatch) {
        return {
          verdict: 'ds-mismatch',
          title: 'The DS record points at a key the zone does not publish.',
          lines: ['DS key tag ' + tags(ds) + ', zone key tag ' + tags(keys) + '.',
                  'Usually a key rotation where the DS at the registrar was never updated.'],
          matches: matches
        };
      }
      return {
        verdict: 'signed-not-validated',
        title: 'The records exist, but no resolver set the authenticated flag.',
        lines: ['DS and DNSKEY records are published and match, yet validation did not ' +
                'complete. Worth investigating before relying on it.'],
        matches: matches
      };
    }

    if (keys.length) {
      return {
        verdict: 'keys-without-ds',
        title: 'The zone is signed, but nothing vouches for it.',
        lines: ['DNSKEY records exist, but the parent has no DS record, so no resolver has any ' +
                'reason to trust them.',
                'The signing is doing no work. Publish the DS record at your registrar.'],
        matches: matches
      };
    }

    return {
      verdict: 'unsigned',
      title: 'This domain does not use DNSSEC.',
      lines: ['No DS record at the parent and no keys in the zone. Answers are unsigned, which ' +
              'is the normal state for most of the internet - it is not a fault.'],
      matches: matches
    };
  }

  function recordsOf(json, type) {
    if (!json) { return []; }
    if (!json.Answer) { return []; }
    return json.Answer.filter(function (a) { return a.type === type; })
                      .map(function (a) { return String(a.data); });
  }

  function cleanDomain(raw) {
    var s = String(raw == null ? '' : raw).trim().toLowerCase();
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    s = s.replace(/^[^@/]*@/, '');
    s = s.split('/')[0].split('?')[0].split('#')[0];
    s = s.replace(/:\d+$/, '');
    s = s.replace(/\.$/, '');
    return s;
  }

  /**
   * Run the five queries and collect the state decide() needs.
   *
   * DNSKEY is fetched with cd=1 (validation OFF) on purpose. For a broken zone
   * the resolver SERVFAILs the DNSKEY lookup too, so with validation on you see
   * no keys at all - which hides exactly the evidence that says what broke.
   */
  function gather(domain, opts) {
    opts = opts || {};
    var f = opts.fetch || (typeof fetch === 'function' ? fetch : null);
    if (!f) { return Promise.reject(new Error('no fetch available - pass opts.fetch')); }
    var res = opts.resolvers || RESOLVERS;

    function q(base, type, cd) {
      var url = base + '?name=' + encodeURIComponent(domain) + '&type=' + type + (cd ? '&cd=1' : '');
      return Promise.resolve()
        .then(function () { return f(url, { headers: { Accept: 'application/dns-json' } }); })
        .then(function (r) { return r.ok ? r.json() : null; })
        .catch(function () { return null; });
    }

    return Promise.all([
      q(res.google, 'A', false),
      q(res.google, 'A', true),
      q(res.google, 'DS', false),
      q(res.google, 'DNSKEY', true),
      q(res.cloudflare, 'A', false)
    ]).then(function (r) {
      var gA = r[0], gCd = r[1], gDs = r[2], gKey = r[3], cfA = r[4];
      var st = {
        ds: recordsOf(gDs, TYPE_DS).map(parseDs).filter(Boolean),
        keys: recordsOf(gKey, TYPE_DNSKEY).map(parseDnskey).filter(Boolean),
        ad: false,
        servfail: false,
        worksWithCd: false,
        answered: gA !== null || cfA !== null
      };
      if (gA !== null) { if (gA.AD === true) { st.ad = true; } }
      if (cfA !== null) { if (cfA.AD === true) { st.ad = true; } }
      if (gA !== null) { if (gA.Status === STATUS_SERVFAIL) { st.servfail = true; } }
      if (st.servfail) {
        if (gCd !== null) { if (gCd.Status === STATUS_NOERROR) { st.worksWithCd = true; } }
      }
      return st;
    });
  }

  /** Everything at once: gather, decide, and the algorithm/digest findings. */
  function check(raw, opts) {
    var domain = cleanDomain(raw);
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) {
      return Promise.reject(new Error('not a domain name: ' + JSON.stringify(raw)));
    }
    return gather(domain, opts).then(function (st) {
      if (!st.answered) {
        return { domain: domain, verdict: 'no-answer', title: 'Neither resolver answered.',
                 lines: ['Both DoH lookups failed, so nothing can be concluded.'],
                 ds: [], keys: [], matches: [], weak: [] };
      }
      var v = decide(st);
      var weak = [];
      st.keys.forEach(function (k) {
        if (WEAK_ALGORITHMS[k.algorithm]) { weak.push('key algorithm ' + algorithmName(k.algorithm)); }
      });
      st.ds.forEach(function (d) {
        if (WEAK_DIGESTS[d.digestType]) { weak.push('DS digest ' + DIGESTS[d.digestType]); }
      });
      return {
        domain: domain,
        verdict: v.verdict,
        title: v.title,
        lines: v.lines,
        ad: st.ad,
        ds: st.ds,
        keys: st.keys,
        matches: v.matches,
        weak: weak
      };
    });
  }

  return {
    check: check,
    gather: gather,
    decide: decide,
    parseDs: parseDs,
    parseDnskey: parseDnskey,
    keyTag: keyTag,
    matchDs: matchDs,
    dnskeyRdata: dnskeyRdata,
    dsDigestInput: dsDigestInput,
    nameToWire: nameToWire,
    cleanDomain: cleanDomain,
    algorithmName: algorithmName,
    RESOLVERS: RESOLVERS,
    DIGESTS: DIGESTS
  };
});
