/* Copyright(C) 2026, yzj/allhkpro. MIT license.
 *
 * test/hikvision-digest.test.ts: Digest auth unit tests (RFC 2617).
 *
 * Tests vectors:
 *   · RFC 2617 §3.5 example("testrealm@host.com" / Mufasa / "Circle Of Life")
 *   · Hikvision real-world realm("IP Camera(GE706)") with parens
 */

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { buildResponse, parseChallenge } from "../src/hikvision-digest.js";

describe("parseChallenge", () => {

  test("parses RFC 2617 example", () => {

    const h = 'Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"';
    const c = parseChallenge(h);

    assert.equal(c.realm, "testrealm@host.com");
    assert.equal(c.nonce, "dcd98b7102dd2f0e8b11d0f600bfb0c093");
    assert.equal(c.qop, "auth,auth-int");
    assert.equal(c.opaque, "5ccc069c403ebaf9f0171e9517f40e41");
  });

  test("parses Hikvision realm with parentheses", () => {

    const h = 'Digest qop="auth", realm="IP Camera(GE706)", nonce="326564323a30646430356436323a2be0e3bced9dfcda4067457df1b3ff46", stale="FALSE"';
    const c = parseChallenge(h);

    assert.equal(c.realm, "IP Camera(GE706)");
    assert.equal(c.qop, "auth");
    assert.ok(c.nonce?.startsWith("326564323a"));
  });

  test("parses MD5 algorithm field", () => {

    const c = parseChallenge('Digest realm="r", nonce="n", algorithm=MD5, qop="auth"');

    assert.equal(c.algorithm, "MD5");
  });

  test("strips lowercase digest keyword (some old firmware)", () => {

    const c = parseChallenge('digest realm="r", nonce="n"');

    assert.equal(c.realm, "r");
  });

  test("parses unquoted bare values", () => {

    const c = parseChallenge('Digest realm="r", nonce="n", algorithm=MD5, stale=FALSE');

    assert.equal(c.algorithm, "MD5");
    assert.equal(c.stale, "FALSE");
  });

  test("rejects non-Digest challenge", () => {

    assert.throws(() => parseChallenge("Basic realm=foo"), /not a Digest challenge/);
  });
});

describe("buildResponse", () => {

  test("matches RFC 2617 §3.5 standard vector", () => {

    // RFC 2617 §3.5:
    //   user="Mufasa", password="Circle Of Life",
    //   realm="testrealm@host.com",
    //   nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093",
    //   uri="/dir/index.html", qop="auth",
    //   cnonce="0a4f113b", nc=1
    //   expected response = "6629fae49393a05397450978507c4ef1"
    const challenge = {

      realm: "testrealm@host.com",
      nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093",
      qop: "auth",
      opaque: "5ccc069c403ebaf9f0171e9517f40e41",
    };
    const header = buildResponse(challenge, "GET", "/dir/index.html", "Mufasa", "Circle Of Life",
      { cnonce: "0a4f113b", nc: 1 });

    assert.match(header, /response="6629fae49393a05397450978507c4ef1"/);
    assert.match(header, /username="Mufasa"/);
    assert.match(header, /uri="\/dir\/index.html"/);
    assert.match(header, /nc=00000001/);
    assert.match(header, /cnonce="0a4f113b"/);
    assert.match(header, /qop=auth/);
    assert.ok(header.startsWith("Digest "));
  });

  test("includes opaque when challenge has it", () => {

    const ch = { realm: "r", nonce: "n", qop: "auth", opaque: "OPAQUEVALUE" };
    const h = buildResponse(ch, "GET", "/x", "u", "p", { cnonce: "c", nc: 1 });

    assert.match(h, /opaque="OPAQUEVALUE"/);
  });

  test("omits opaque when absent", () => {

    const ch = { realm: "r", nonce: "n", qop: "auth" };
    const h = buildResponse(ch, "GET", "/x", "u", "p", { cnonce: "c", nc: 1 });

    assert.doesNotMatch(h, /opaque/);
  });

  test("RFC 2069 legacy mode (no qop)", () => {

    const ch = { realm: "r", nonce: "n" };
    const h = buildResponse(ch, "GET", "/x", "u", "p", { cnonce: "c", nc: 1 });

    assert.doesNotMatch(h, /qop/);
    assert.match(h, /response="/);
  });

  test("rejects unsupported algorithm", () => {

    const ch = { realm: "r", nonce: "n", algorithm: "SHA-1" };

    assert.throws(() => buildResponse(ch, "GET", "/x", "u", "p", { cnonce: "c", nc: 1 }),
      /unsupported Digest algorithm/);
  });

  test("explicit MD5 algorithm survives", () => {

    const ch = { realm: "r", nonce: "n", qop: "auth", algorithm: "MD5" };
    const h = buildResponse(ch, "GET", "/x", "u", "p", { cnonce: "c", nc: 1 });

    assert.match(h, /algorithm=MD5/);
    assert.match(h, /response=/);
  });

  test("nc formatted as 8-digit hex", () => {

    const ch = { realm: "r", nonce: "n", qop: "auth" };
    const h1 = buildResponse(ch, "GET", "/x", "u", "p", { cnonce: "c", nc: 1 });
    const h2 = buildResponse(ch, "GET", "/x", "u", "p", { cnonce: "c", nc: 255 });

    assert.match(h1, /nc=00000001/);
    assert.match(h2, /nc=000000ff/);
  });
});
