/* Original work Copyright(C) 2017-2026, HJD (https://github.com/hjdhjd), ISC license.
 * Modifications Copyright(C) 2026, yzj/allhkpro, MIT license.
 *
 * index.ts: Hikvision device classes (UniFi-only classes camera-package/chime/light/
 *           liveviews/sensor/viewer removed in fork; doorbell/securitysystem/
 *           nvr-systeminfo retained as Hikvision has analogous concepts).
 */
export * from "./hikvision-camera.js";
export * from "./hikvision-device.js";
export * from "./hikvision-doorbell.js";
export * from "./hikvision-nvr-systeminfo.js";
export * from "./hikvision-securitysystem.js";

export * from "./hikvision-camera-package.js";  // stub for TS compat
