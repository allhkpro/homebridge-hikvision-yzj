/* Original work Copyright(C) 2017-2026, HJD (https://github.com/hjdhjd), ISC license.
 * Modifications Copyright(C) 2026, yzj/allhkpro, MIT license.
 *
 * hikvision-camera-package.ts: STUB.
 *
 * UniFi G4 Doorbell Pro has a rear-facing "package" camera (small wide-angle for
 * doorstep package detection). Hikvision doorbell hardware (DS-KB6403 etc.) does
 * not have this concept.
 *
 * This stub exists only to satisfy TypeScript imports in hikvision-doorbell.ts
 * during the W2 fork/rename phase. The class is never instantiated at runtime
 * because we never set `packageCamera` on Hikvision devices.
 *
 * TODO yzj: W3-W4 — when we replace unifi-protect protocol layer with our own
 *           hikvision-api.ts, audit hikvision-doorbell.ts and remove all
 *           packageCamera references (it was UniFi-specific).
 */

import { HikvisionCamera } from "./hikvision-camera.js";

/** Stub class. Never instantiated on Hikvision; preserved only for TS type compat. */
export class ProtectCameraPackage extends HikvisionCamera {
  // Intentionally empty.
}

/** Re-export under the original UniFi name so existing internal references still
 *  resolve (HBUP code does `Nullable<ProtectCameraPackage>`). */
