/* Copyright(C) 2026, yzj/allhkpro. MIT license.
 *
 * hikvision-alertstream.ts: ISAPI alertStream parser — replaces UniFi WebSocket events.
 *
 * Protocol: `GET /ISAPI/Event/notification/alertStream`
 *   - Content-Type: multipart/mixed; boundary=<MIME_boundary>
 *   - Each part is one `<EventNotificationAlert>` XML
 *   - Long-poll, persistent HTTP connection with Digest auth
 *
 * Event types (DS-2CD3T67SWDV3-L basic firmware):
 *   VMD             - Video motion detection
 *   videoloss       - Signal lost
 *   tamperdetection - Camera covered/moved
 *   linedetection   - Line crossing (smart)
 *   fielddetection  - Intrusion/region (smart)
 *   regionEntrance / regionExiting - region zone events
 *   scenechangedetection - camera moved
 *
 * AcuSense / iDS firmware adds:
 *   `<DetectionTarget>human|vehicle</DetectionTarget>`
 *
 * Tests: test/hikvision-alertstream.test.ts.
 */

/** A single alertStream event extracted from one multipart part. */
export interface AlertStreamEvent {

  /** Raw event type (VMD / videoloss / tamperdetection / linedetection / etc). */
  eventType: string;

  /** "active" / "inactive" — start vs end of the event window. */
  eventState?: string;

  /** Channel ID (1..N on NVR; always 1 on standalone IPC). */
  channelID?: string;

  /** ISO timestamp (camera local timezone, e.g. `2026-05-09T17:48:55+08:00`). */
  dateTime?: string;

  /** Counter incremented within a single ongoing event. */
  activePostCount?: string;

  /** AcuSense classification. Undefined on basic firmware. */
  detectionTarget?: "human" | "vehicle" | string;

  /** Free-form human description from camera. */
  eventDescription?: string;

  /** Pass-through of all other XML top-level fields (DetectionRegionList etc). */
  [key: string]: string | undefined | unknown;
}

/** Parse a single `<EventNotificationAlert>` XML payload into a structured event.
 *
 * Returns `null` on:
 * - empty / whitespace-only buffer
 * - non-`EventNotificationAlert` root element
 * - malformed XML
 * - missing `<eventType>` field
 */
export function parseAlertXml(xmlBytes: Buffer | Uint8Array | string): AlertStreamEvent | null {

  let xml: string;

  if (typeof xmlBytes === "string") {

    xml = xmlBytes;
  } else if (xmlBytes && xmlBytes.length > 0) {

    xml = Buffer.from(xmlBytes).toString("utf-8");
  } else {

    return null;
  }

  if (!xml.trim()) {

    return null;
  }

  if (!xml.includes("<EventNotificationAlert")) {

    return null;
  }

  // Extract single tags from the flat schema. We don't need full XML parsing for this.
  const get = (tag: string): string | undefined => {

    const m = xml.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));

    return m ? m[1].trim() : undefined;
  };

  const eventType = get("eventType");

  if (!eventType) {

    return null;
  }

  const out: AlertStreamEvent = {

    eventType,
    eventState: get("eventState"),
    channelID: get("channelID"),
    dateTime: get("dateTime"),
    activePostCount: get("activePostCount"),
    eventDescription: get("eventDescription"),
  };

  const target = get("DetectionTarget") ?? get("targetType");

  if (target) {

    out.detectionTarget = target;
  }

  return out;
}

/** Streaming parser for `multipart/mixed` alertStream HTTP body.
 *
 * Hikvision sends each event as a complete multipart part with a `Content-Length`
 * header. We use that length to slice exact body bytes (rather than waiting for
 * the next boundary, which means the last frame would never emit).
 *
 * Usage:
 * ```ts
 * const parser = new AlertStreamParser(Buffer.from("MIME_boundary"));
 * for await (const chunk of response.body) {
 *   for (const event of parser.feed(chunk)) {
 *     handleEvent(event);
 *   }
 * }
 * ```
 */
export class AlertStreamParser {

  private readonly boundary: Buffer;
  private buffer: Buffer = Buffer.alloc(0);

  /** @param boundary - Boundary string from the response Content-Type header (without leading `--`). */
  constructor(boundary: string | Buffer) {

    const raw = Buffer.isBuffer(boundary) ? boundary : Buffer.from(boundary);
    const dashes = Buffer.from("--");

    if (raw.length >= 2 && raw[0] === 0x2d && raw[1] === 0x2d) {

      this.boundary = raw;
    } else {

      this.boundary = Buffer.concat([dashes, raw]);
    }
  }

  /** Feed a chunk of bytes; iterate yields complete events. */
  *feed(chunk: Buffer | Uint8Array): IterableIterator<AlertStreamEvent> {

    if (chunk && chunk.length > 0) {

      this.buffer = Buffer.concat([this.buffer, Buffer.from(chunk)]);
    }

    while (true) {

      const result = this.tryTakeOne();

      if (result === NEED_MORE) {

        return;
      }

      if (result === SKIPPED) {

        continue;
      }

      yield result;
    }
  }

  /** Internal: try to extract one frame from the current buffer. */
  private tryTakeOne(): AlertStreamEvent | typeof NEED_MORE | typeof SKIPPED {

    // 1) Find boundary anywhere in buffer.
    const i = this.buffer.indexOf(this.boundary);

    if (i < 0) {

      // Cap buffer growth — if no boundary found in 4KB, only keep last boundary-sized
      // bytes (could be a half-boundary at the end).
      if (this.buffer.length > 4096) {

        this.buffer = this.buffer.subarray(this.buffer.length - this.boundary.length);
      }

      return NEED_MORE;
    }

    // Discard everything before the boundary.
    if (i > 0) {

      this.buffer = this.buffer.subarray(i);
    }

    // 2) Find headers end (\r\n\r\n) after the boundary line.
    const hdrEnd = this.buffer.indexOf(CRLF2, this.boundary.length);

    if (hdrEnd < 0) {

      return NEED_MORE;
    }

    // 3) Parse Content-Length header (case-insensitive).
    const headers = this.buffer.subarray(this.boundary.length, hdrEnd).toString("utf-8");
    const bodyStart = hdrEnd + 4;
    const m = headers.match(/Content-Length:\s*(\d+)/i);

    if (!m) {

      // Fallback: no Content-Length — find next boundary.
      const next = this.buffer.indexOf(this.boundary, bodyStart);

      if (next < 0) {

        return NEED_MORE;
      }

      const body = this.buffer.subarray(bodyStart, next);
      this.buffer = this.buffer.subarray(next);

      return this.dispatch(body);
    }

    // 4) Slice body precisely by Content-Length.
    const contentLength = parseInt(m[1], 10);
    const bodyEnd = bodyStart + contentLength;

    if (this.buffer.length < bodyEnd) {

      return NEED_MORE;
    }

    const body = this.buffer.subarray(bodyStart, bodyEnd);
    this.buffer = this.buffer.subarray(bodyEnd);

    return this.dispatch(body);
  }

  private dispatch(body: Buffer): AlertStreamEvent | typeof SKIPPED {

    const trimmed = trimEnds(body);

    if (trimmed.length === 0) {

      return SKIPPED;
    }

    const event = parseAlertXml(trimmed);

    if (event === null) {

      return SKIPPED;
    }

    return event;
  }

  /** Test/debug: get current buffer length (for the unbounded-growth test). */
  get bufferLength(): number {

    return this.buffer.length;
  }
}

/** Trim leading/trailing whitespace bytes from a Buffer slice. */
function trimEnds(buf: Buffer): Buffer {

  let start = 0;
  let end = buf.length;

  while (start < end && isWhitespace(buf[start])) {

    start++;
  }

  while (end > start && isWhitespace(buf[end - 1])) {

    end--;
  }

  return buf.subarray(start, end);
}

function isWhitespace(byte: number): boolean {

  return byte === 0x20 || byte === 0x09 || byte === 0x0d || byte === 0x0a;
}

const NEED_MORE = Symbol("NEED_MORE");
const SKIPPED = Symbol("SKIPPED");
const CRLF2 = Buffer.from("\r\n\r\n");
