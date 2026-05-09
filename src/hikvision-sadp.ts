/* Copyright(C) 2026, yzj/allhkpro. MIT license.
 *
 * hikvision-sadp.ts: Search Active Device Protocol (SADP) — Hikvision LAN device discovery.
 *
 * Protocol summary:
 *  - Client sends an XML inquiry to multicast group 239.255.255.250:37020
 *  - Activated Hikvision devices unicast a `<ProbeMatch>` XML response back
 *  - No authentication required; any LAN client can discover
 *  - Hikvision-private but format is publicly documented; can be disabled via
 *    `/ISAPI/System/Network/Discovery/UPnP` per-device
 *
 * Tests: test/hikvision-sadp.test.ts (parse real-world ProbeMatch + UUID format check).
 */

import { createSocket, type RemoteInfo, type Socket } from "node:dgram";
import { randomUUID } from "node:crypto";

export const SADP_MULTICAST_HOST = "239.255.255.250";
export const SADP_MULTICAST_PORT = 37020;

/** Parsed information about a Hikvision device discovered via SADP. */
export interface SadpDevice {

  host: string;
  mac: string;
  model: string;
  serial: string;
  httpPort: number;
  commandPort: number;
  firmware: string;
  activated: boolean;
}

/** Build a SADP inquiry XML packet (UTF-8 bytes ready for `socket.send`).
 *
 * @param uuid - Optional explicit UUID (testing); a random UUIDv4 is used by default.
 * @returns UTF-8 encoded XML bytes.
 */
export function buildInquiryXml(uuid?: string): Buffer {

  const u = uuid ?? randomUUID();
  const body = '<?xml version="1.0" encoding="utf-8"?>\r\n'
    + "<Probe>\r\n"
    + `<Uuid>${u}</Uuid>\r\n`
    + "<Types>inquiry</Types>\r\n"
    + "</Probe>";

  return Buffer.from(body, "utf-8");
}

/** Parse a `<ProbeMatch>` SADP response packet.
 *
 * @param packet - Raw UDP datagram bytes.
 * @returns Device info or `null` if invalid / not a ProbeMatch / missing required fields.
 */
export function parseResponse(packet: Buffer | Uint8Array): SadpDevice | null {

  if (!packet || packet.length === 0) {

    return null;
  }

  let xml: string;

  try {

    xml = Buffer.from(packet).toString("utf-8");
  } catch {

    return null;
  }

  // Best-effort plain-text XML extraction. Hikvision's ProbeMatch is simple flat XML;
  // we don't pull in xml2js for this just to read 12 fields.
  if (!xml.includes("<ProbeMatch>")) {

    return null;
  }

  const get = (tag: string): string | undefined => {

    const m = xml.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));

    return m ? m[1].trim() : undefined;
  };

  const host = get("IPv4Address");
  const serial = get("DeviceSN");

  if (!host || !serial) {

    return null;
  }

  const macRaw = get("MAC") ?? "";
  // Hikvision uses dashes, we normalize to colons (lowercase).
  const mac = macRaw ? macRaw.replace(/-/g, ":").toLowerCase() : "";

  const intOr = (v: string | undefined, def: number): number => {

    if (v === undefined) {

      return def;
    }

    const n = parseInt(v, 10);

    return Number.isFinite(n) ? n : def;
  };

  return {

    host,
    mac,
    model: get("DeviceDescription") ?? "",
    serial,
    httpPort: intOr(get("HttpPort"), 80),
    commandPort: intOr(get("CommandPort"), 8000),
    firmware: get("SoftwareVersion") ?? "",
    activated: (get("Activated") ?? "").toLowerCase() === "true",
  };
}

/** Broadcast a SADP inquiry on the LAN and collect responses for `timeoutMs` milliseconds.
 *
 * Deduplicates results by `(host, serial)` — same device may respond multiple times
 * if it has multiple network interfaces.
 *
 * @param timeoutMs - Listen window after broadcast (default 3 s).
 * @returns List of activated Hikvision devices found.
 */
export async function broadcast(timeoutMs = 3000): Promise<SadpDevice[]> {

  const responses: SadpDevice[] = [];

  return new Promise<SadpDevice[]>((resolve) => {

    const socket: Socket = createSocket({ type: "udp4", reuseAddr: true });

    socket.on("error", () => {

      // Best-effort discovery — close on error and return whatever we have.
      try {

        socket.close();
      } catch {

        // No-op.
      }

      resolve(dedupe(responses));
    });

    socket.on("message", (msg: Buffer, _rinfo: RemoteInfo) => {

      const dev = parseResponse(msg);

      if (dev) {

        responses.push(dev);
      }
    });

    socket.on("listening", () => {

      try {

        socket.setMulticastTTL(2);
      } catch {

        // No-op (some platforms don't allow this).
      }

      const payload = buildInquiryXml();

      socket.send(payload, SADP_MULTICAST_PORT, SADP_MULTICAST_HOST, (err) => {

        if (err) {

          try {

            socket.close();
          } catch {

            // No-op.
          }

          resolve(dedupe(responses));
        }
      });
    });

    socket.bind(0, "0.0.0.0");

    // Stop listening after timeoutMs.
    setTimeout(() => {

      try {

        socket.close();
      } catch {

        // No-op.
      }

      resolve(dedupe(responses));
    }, timeoutMs);
  });
}

/** Deduplicate by `(host, serial)`, preserving first occurrence. */
function dedupe(devices: SadpDevice[]): SadpDevice[] {

  const seen = new Set<string>();
  const out: SadpDevice[] = [];

  for (const d of devices) {

    const key = `${d.host}|${d.serial}`;

    if (seen.has(key)) {

      continue;
    }

    seen.add(key);
    out.push(d);
  }

  return out;
}
