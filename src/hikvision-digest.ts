/* Copyright(C) 2026, yzj/allhkpro. MIT license.
 *
 * hikvision-digest.ts: HTTP Digest authentication (RFC 2617) for Hikvision ISAPI.
 *
 * Why we wrote this:
 * - Hikvision ISAPI requires Digest auth with MD5+qop=auth (firmware default)
 * - Node `undici` doesn't have built-in Digest support
 * - Pure stdlib (`node:crypto`), no external deps
 *
 * Implementation scope:
 *   ✅ MD5 algorithm (RFC 2617 §3.2.1)
 *   ✅ qop=auth (modern, with nc/cnonce)
 *   ✅ No-qop legacy mode (RFC 2069)
 *   ✅ Hikvision realm "IP Camera(GE706)" with parens
 *   ❌ MD5-sess (Hikvision doesn't use)
 *   ❌ qop=auth-int (would need entity-body digest)
 *   ❌ SHA-256 / SHA-512 (future)
 *
 * Tests: test/hikvision-digest.test.ts (RFC 2617 §3.5 standard vector + Hikvision real-world).
 */

import { createHash } from "node:crypto";

/** Parsed WWW-Authenticate Digest challenge. */
export interface DigestChallenge {

  realm: string;
  nonce: string;
  qop?: string;
  opaque?: string;
  algorithm?: string;
  stale?: string;
  [key: string]: string | undefined;
}

/** Parse a `WWW-Authenticate: Digest ...` header into a challenge object.
 *
 * Accepts both quoted (`realm="..."`) and bare values (`algorithm=MD5`). Tolerates
 * lowercase `digest` keyword (some old Hikvision firmware sends lowercase).
 *
 * @param wwwAuthenticate - The full header value (e.g. `Digest qop="auth", realm="..."`).
 * @returns Field dictionary with at least `realm` and `nonce`.
 * @throws Error if not a Digest challenge.
 */
export function parseChallenge(wwwAuthenticate: string): DigestChallenge {

  const s = wwwAuthenticate.trim();

  if (!s.toLowerCase().startsWith("digest")) {

    throw new Error(`not a Digest challenge: ${JSON.stringify(wwwAuthenticate)}`);
  }

  // Strip the "Digest" / "digest" prefix.
  const body = s.slice(6).replace(/^\s+/, "");

  const out: DigestChallenge = { realm: "", nonce: "" };

  // Match key=("value" | bare_value), comma-separated. Permits parens (Hikvision realm),
  // @ (RFC realm), and other characters in quoted strings via `[^"\\]|\\.`.
  const pattern = /\s*([a-zA-Z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,"\s]+))\s*,?/g;

  let m: RegExpExecArray | null;

  while ((m = pattern.exec(body)) !== null) {

    const key = m[1].toLowerCase();
    let val = m[2] !== undefined ? m[2] : m[3];

    // Unescape backslash-quoted chars.
    if (m[2] !== undefined) {

      val = val.replace(/\\"/g, "\"").replace(/\\\\/g, "\\");
    }

    out[key] = val;
  }

  return out;
}

/** Build a Digest `Authorization` header value.
 *
 * @param challenge - Result from `parseChallenge`.
 * @param method - HTTP method (GET/POST/PUT/DELETE).
 * @param uri - Request URI path only (e.g. `/ISAPI/System/deviceInfo`).
 * @param user - Username.
 * @param password - Password.
 * @param cnonce - Client nonce (8-16 hex bytes; use `randomBytes(8).toString('hex')`).
 * @param nc - Request counter (1, 2, 3, ...). Formatted as 8-digit hex.
 * @returns Full header value starting with `Digest `.
 * @throws Error if algorithm is unsupported (only MD5 / unset accepted).
 */
export function buildResponse(
  challenge: DigestChallenge,
  method: string,
  uri: string,
  user: string,
  password: string,
  options: { cnonce: string; nc?: number },
): string {

  const realm = challenge.realm;
  const nonce = challenge.nonce;
  const qopField = (challenge.qop ?? "").trim();
  const algorithm = (challenge.algorithm ?? "MD5").toUpperCase();
  const opaque = challenge.opaque;
  const cnonce = options.cnonce;
  const nc = options.nc ?? 1;

  if (algorithm !== "MD5" && algorithm !== "") {

    throw new Error(`unsupported Digest algorithm: ${JSON.stringify(algorithm)}`);
  }

  // qop is comma-separated list of supported qops. We only do "auth", not "auth-int".
  let qopChosen = "";

  if (qopField) {

    const opts = qopField.split(",").map(q => q.trim());

    if (opts.includes("auth")) {

      qopChosen = "auth";
    } else if (opts.includes("auth-int")) {

      throw new Error("auth-int qop not supported");
    }
  }

  const ha1 = md5Hex(`${user}:${realm}:${password}`);
  const ha2 = md5Hex(`${method}:${uri}`);
  const ncHex = nc.toString(16).padStart(8, "0");

  let response: string;

  if (qopChosen === "auth") {

    // RFC 2617: response = MD5(HA1:nonce:nc:cnonce:qop:HA2)
    response = md5Hex(`${ha1}:${nonce}:${ncHex}:${cnonce}:${qopChosen}:${ha2}`);
  } else {

    // RFC 2069 legacy: response = MD5(HA1:nonce:HA2)
    response = md5Hex(`${ha1}:${nonce}:${ha2}`);
  }

  const parts: string[] = [
    `username="${user}"`,
    `realm="${realm}"`,
    `nonce="${nonce}"`,
    `uri="${uri}"`,
    `response="${response}"`,
  ];

  if (challenge.algorithm !== undefined) {

    parts.push(`algorithm=${algorithm}`);
  }

  if (opaque) {

    parts.push(`opaque="${opaque}"`);
  }

  if (qopChosen) {

    parts.push(`qop=${qopChosen}`);
    parts.push(`nc=${ncHex}`);
    parts.push(`cnonce="${cnonce}"`);
  }

  return "Digest " + parts.join(", ");
}

/** Hex-encoded MD5 digest of a UTF-8 string (RFC 2617 lowercase output). */
function md5Hex(s: string): string {

  return createHash("md5").update(s, "utf8").digest("hex");
}
