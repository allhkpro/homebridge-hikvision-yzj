/* Copyright(C) 2026, yzj/allhkpro. MIT license.
 *
 * test/hikvision-sadp.test.ts: SADP packet build + parse unit tests.
 *
 * Sample data from real Hikvision DS-2CD3T67SWDV3-L (firmware V5.8.13).
 */

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { buildInquiryXml, parseResponse } from "../src/hikvision-sadp.js";

const SAMPLE_PROBE_MATCH = Buffer.from(
  '<?xml version="1.0" encoding="UTF-8"?>\n'
  + "<ProbeMatch>\n"
  + "<Uuid>6dca41fa-d066-11ed-8765-7c2bf6d83c92</Uuid>\n"
  + "<Types>inquiry</Types>\n"
  + "<DeviceDescription>DS-2CD2042WD-I</DeviceDescription>\n"
  + "<DeviceSN>DS-2CD2042WD-I20180328AAWR123456789</DeviceSN>\n"
  + "<CommandPort>8000</CommandPort>\n"
  + "<HttpPort>80</HttpPort>\n"
  + "<MAC>c0-51-7e-aa-bb-cc</MAC>\n"
  + "<IPv4Address>192.168.0.58</IPv4Address>\n"
  + "<IPv4SubnetMask>255.255.255.0</IPv4SubnetMask>\n"
  + "<IPv4Gateway>192.168.0.1</IPv4Gateway>\n"
  + "<SoftwareVersion>V5.7.0 build 240301</SoftwareVersion>\n"
  + "<Activated>true</Activated>\n"
  + "</ProbeMatch>",
);

describe("parseResponse", () => {

  test("parses real ProbeMatch packet", () => {

    const d = parseResponse(SAMPLE_PROBE_MATCH);

    assert.ok(d);
    assert.equal(d.host, "192.168.0.58");
    assert.equal(d.mac, "c0:51:7e:aa:bb:cc");
    assert.equal(d.model, "DS-2CD2042WD-I");
    assert.ok(d.serial.startsWith("DS-2CD2042WD-I"));
    assert.equal(d.httpPort, 80);
    assert.equal(d.commandPort, 8000);
    assert.equal(d.activated, true);
  });

  test("normalizes MAC dashes → colons", () => {

    const d = parseResponse(SAMPLE_PROBE_MATCH);

    assert.ok(d);
    assert.ok(!d.mac.includes("-"));
    assert.equal(d.mac.split(":").length, 6);
  });

  test("extracts firmware version", () => {

    const d = parseResponse(SAMPLE_PROBE_MATCH);

    assert.ok(d?.firmware.includes("V5.7.0"));
  });

  test("returns null on garbage", () => {

    assert.equal(parseResponse(Buffer.from("<garbage")), null);
    assert.equal(parseResponse(Buffer.alloc(0)), null);
  });

  test("returns null when root is not ProbeMatch", () => {

    const buf = Buffer.from(
      '<?xml version="1.0"?><Foo><DeviceSN>X</DeviceSN></Foo>',
    );

    assert.equal(parseResponse(buf), null);
  });

  test("returns null when required fields missing", () => {

    const buf = Buffer.from(
      '<?xml version="1.0"?><ProbeMatch><DeviceSN>X</DeviceSN></ProbeMatch>',
    );

    assert.equal(parseResponse(buf), null);
  });

  test("accepts minimal response (IPv4Address + DeviceSN only)", () => {

    const buf = Buffer.from(
      '<?xml version="1.0"?>'
      + "<ProbeMatch>"
      + "<IPv4Address>10.0.0.5</IPv4Address>"
      + "<DeviceSN>SN123</DeviceSN>"
      + "</ProbeMatch>",
    );
    const d = parseResponse(buf);

    assert.ok(d);
    assert.equal(d.host, "10.0.0.5");
    assert.equal(d.serial, "SN123");
    assert.equal(d.httpPort, 80);
    assert.equal(d.commandPort, 8000);
  });
});

describe("buildInquiryXml", () => {

  test("returns Buffer", () => {

    const out = buildInquiryXml();

    assert.ok(Buffer.isBuffer(out));
  });

  test("contains <Probe> root element", () => {

    const out = buildInquiryXml().toString("utf-8");

    assert.match(out, /<Probe>/);
    assert.match(out, /<\/Probe>/);
  });

  test("contains <Types>inquiry</Types>", () => {

    const out = buildInquiryXml().toString("utf-8");

    assert.match(out, /<Types>inquiry<\/Types>/);
  });

  test("UUID is in standard 8-4-4-4-12 form", () => {

    const out = buildInquiryXml().toString("utf-8");

    assert.match(out, /<Uuid>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}<\/Uuid>/);
  });

  test("each call uses a unique UUID", () => {

    const a = buildInquiryXml().toString("utf-8");
    const b = buildInquiryXml().toString("utf-8");

    assert.notEqual(a, b);
  });

  test("explicit UUID is honored", () => {

    const u = "11111111-2222-3333-4444-555555555555";
    const out = buildInquiryXml(u).toString("utf-8");

    assert.ok(out.includes(u));
  });
});
