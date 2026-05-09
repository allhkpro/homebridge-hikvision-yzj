/* Copyright(C) 2026, yzj/allhkpro. MIT license.
 *
 * test/hikvision-alertstream.test.ts: alertStream parser unit tests.
 */

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { AlertStreamParser, parseAlertXml } from "../src/hikvision-alertstream.js";

const VMD_XML = Buffer.from(
  '<EventNotificationAlert version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">\n'
  + "<ipAddress>192.168.0.58</ipAddress>\n"
  + "<portNo>80</portNo>\n"
  + "<protocolType>HTTP</protocolType>\n"
  + "<macAddress>84:94:59:da:bc:2d</macAddress>\n"
  + "<channelID>1</channelID>\n"
  + "<dateTime>2026-05-09T17:48:55+08:00</dateTime>\n"
  + "<activePostCount>1</activePostCount>\n"
  + "<eventType>VMD</eventType>\n"
  + "<eventState>active</eventState>\n"
  + "<eventDescription>Motion alarm</eventDescription>\n"
  + "</EventNotificationAlert>",
);

const VIDEOLOSS_XML = Buffer.from(
  "<EventNotificationAlert>\n"
  + "<channelID>1</channelID>\n"
  + "<dateTime>2026-05-09T17:50:00Z</dateTime>\n"
  + "<eventType>videoloss</eventType>\n"
  + "<eventState>inactive</eventState>\n"
  + "</EventNotificationAlert>",
);

const TAMPER_XML = Buffer.from(
  "<EventNotificationAlert>\n"
  + "<channelID>1</channelID>\n"
  + "<eventType>tamperdetection</eventType>\n"
  + "<eventState>active</eventState>\n"
  + "</EventNotificationAlert>",
);

const LINEDETECT_XML = Buffer.from(
  "<EventNotificationAlert>\n"
  + "<channelID>1</channelID>\n"
  + "<eventType>linedetection</eventType>\n"
  + "<eventState>active</eventState>\n"
  + "<DetectionRegionList><DetectionRegionEntry><regionID>1</regionID></DetectionRegionEntry></DetectionRegionList>\n"
  + "</EventNotificationAlert>",
);

const ACUSENSE_VMD_HUMAN = Buffer.from(
  "<EventNotificationAlert>\n"
  + "<channelID>1</channelID>\n"
  + "<eventType>VMD</eventType>\n"
  + "<eventState>active</eventState>\n"
  + "<DetectionTarget>human</DetectionTarget>\n"
  + "</EventNotificationAlert>",
);

function makeFrame(boundary: Buffer, xml: Buffer): Buffer {

  return Buffer.concat([
    Buffer.from("--"), boundary, Buffer.from("\r\n"),
    Buffer.from('Content-Type: application/xml; charset="UTF-8"\r\n'),
    Buffer.from(`Content-Length: ${xml.length}\r\n\r\n`),
    xml,
    Buffer.from("\r\n"),
  ]);
}

describe("parseAlertXml", () => {

  test("parses motion (VMD) event", () => {

    const e = parseAlertXml(VMD_XML);

    assert.equal(e?.eventType, "VMD");
    assert.equal(e?.eventState, "active");
    assert.equal(e?.channelID, "1");
    assert.ok(e?.dateTime?.includes("2026-05-09"));
  });

  test("parses videoloss inactive event", () => {

    const e = parseAlertXml(VIDEOLOSS_XML);

    assert.equal(e?.eventType, "videoloss");
    assert.equal(e?.eventState, "inactive");
  });

  test("parses tamper event", () => {

    const e = parseAlertXml(TAMPER_XML);

    assert.equal(e?.eventType, "tamperdetection");
  });

  test("parses smart linedetection event", () => {

    const e = parseAlertXml(LINEDETECT_XML);

    assert.equal(e?.eventType, "linedetection");
  });

  test("parses AcuSense human classification", () => {

    const e = parseAlertXml(ACUSENSE_VMD_HUMAN);

    assert.equal(e?.eventType, "VMD");
    assert.equal(e?.detectionTarget, "human");
  });

  test("returns null on garbage", () => {

    assert.equal(parseAlertXml(Buffer.from("<garbage")), null);
  });

  test("returns null when root is wrong", () => {

    assert.equal(parseAlertXml(Buffer.from("<Foo><eventType>X</eventType></Foo>")), null);
  });

  test("returns null when eventType missing", () => {

    assert.equal(parseAlertXml(
      Buffer.from("<EventNotificationAlert><channelID>1</channelID></EventNotificationAlert>"),
    ), null);
  });
});

describe("AlertStreamParser (streaming multipart)", () => {

  const BOUNDARY = Buffer.from("MIME_boundary");

  test("yields one event from a complete frame", () => {

    const p = new AlertStreamParser(BOUNDARY);
    const events = [...p.feed(makeFrame(BOUNDARY, VMD_XML))];

    assert.equal(events.length, 1);
    assert.equal(events[0].eventType, "VMD");
  });

  test("yields multiple events from a single chunk", () => {

    const p = new AlertStreamParser(BOUNDARY);
    const data = Buffer.concat([makeFrame(BOUNDARY, VMD_XML), makeFrame(BOUNDARY, TAMPER_XML)]);
    const events = [...p.feed(data)];

    assert.equal(events.length, 2);
    assert.equal(events[0].eventType, "VMD");
    assert.equal(events[1].eventType, "tamperdetection");
  });

  test("survives chunk split mid-frame", () => {

    const p = new AlertStreamParser(BOUNDARY);
    const full = makeFrame(BOUNDARY, VMD_XML);
    const mid = full.length >> 1;
    const a = [...p.feed(full.subarray(0, mid))];
    const b = [...p.feed(full.subarray(mid))];

    assert.equal(a.length + b.length, 1);
  });

  test("byte-by-byte feeding still recovers all 3 frames", () => {

    const p = new AlertStreamParser(BOUNDARY);
    const data = Buffer.concat([
      makeFrame(BOUNDARY, VMD_XML),
      makeFrame(BOUNDARY, VIDEOLOSS_XML),
      makeFrame(BOUNDARY, LINEDETECT_XML),
    ]);
    const events: string[] = [];

    for (let i = 0; i < data.length; i++) {

      for (const e of p.feed(data.subarray(i, i + 1))) {

        events.push(e.eventType);
      }
    }

    assert.deepEqual(events, ["VMD", "videoloss", "linedetection"]);
  });

  test("skips invalid XML frame and continues", () => {

    const p = new AlertStreamParser(BOUNDARY);
    const bad = Buffer.concat([
      Buffer.from("--"), BOUNDARY, Buffer.from("\r\n"),
      Buffer.from("Content-Type: application/xml\r\nContent-Length: 9\r\n\r\n"),
      Buffer.from("<garbage>"),
      Buffer.from("</\r\n"),
      makeFrame(BOUNDARY, VMD_XML),
    ]);
    const events = [...p.feed(bad)];

    assert.equal(events.length, 1);
    assert.equal(events[0].eventType, "VMD");
  });

  test("ignores blank / heartbeat chunks without yielding", () => {

    const p = new AlertStreamParser(BOUNDARY);
    const events = [...p.feed(Buffer.from("\r\n\r\n"))];

    assert.equal(events.length, 0);
  });

  test("buffer does not grow unbounded under repeated feeding", () => {

    const p = new AlertStreamParser(BOUNDARY);
    const frame = makeFrame(BOUNDARY, VMD_XML);

    for (let i = 0; i < 100; i++) {

      [...p.feed(frame)];
    }

    assert.ok(p.bufferLength < 1024,
      `buffer not drained: ${p.bufferLength} bytes`);
  });
});
