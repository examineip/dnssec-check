'use strict';
// node tests/live.js
//
// Hits the real public resolvers. NOT run in CI: CI must not depend on the
// network or on three third-party zones staying the way they are today.
// Use it to confirm the fixtures still describe reality.

const path = require('path');
const d = require(path.join(__dirname, '..', 'dnssec-check.js'));

const CASES = [
  ['cloudflare.com', 'signed-valid'],
  ['dnssec-failed.org', 'broken'],   // deliberately broken test zone
  ['google.com', 'unsigned']
];

let bad = 0;
Promise.all(CASES.map(([dom, want]) =>
  d.check(dom).then((r) => {
    const ok = r.verdict === want;
    if (!ok) { bad++; }
    console.log(`${ok ? 'ok  ' : 'DIFF'}  ${dom.padEnd(20)} ${r.verdict.padEnd(14)} (expected ${want})`);
  }, (e) => { bad++; console.log(`ERR   ${dom}: ${e.message}`); })
)).then(() => {
  console.log(bad ? `\n${bad} differ from expectation - the world may have changed` : '\nall as expected');
  process.exit(bad ? 1 : 0);
});
