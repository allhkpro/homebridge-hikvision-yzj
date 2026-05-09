/* Copyright(C) 2026, yzj/allhkpro. MIT license.
 *
 * hikvision-api.ts: ISAPI HTTP client with auto Digest auth — replaces unifi-protect npm.
 *
 * This is the protocol layer for the Hikvision plugin, analogous to what `unifi-protect`
 * is for HBUP. It provides:
 *
 *   - HikvisionApi class:
 *       · login() - Verify credentials, fetch deviceInfo
 *       · deviceInfo() - GET /ISAPI/System/deviceInfo
 *       · getCameras() - For NVR: enumerate via /ContentMgmt/InputProxy/channels
 *                        For single IPC: synthesize a single channel
 *       · snapshot(channelId) - RTSP keyframe extraction (avoids ISAPI 503)
 *       · openAlertStream() - Long-poll multipart event stream
 *       · request() - Internal Digest-aware HTTP
 *
 *   - Config interfaces:
 *       · HikvisionApiConfig - Constructor input (host/user/password/...)
 *       · HikvisionNvrConfig - Bootstrap response (NVR-level metadata)
 *       · HikvisionCameraConfig - Per-camera/channel metadata
 *
 *   - HikvisionEventPacket - Re-export from hikvision-alertstream.ts.
 *
 * Built on:
 *   - undici (existing dep) for HTTP + chunked streaming
 *   - hikvision-digest.ts (W2) for RFC 2617 Digest
 *   - hikvision-alertstream.ts (W2) for multipart parsing
 *
 * Tests: hikvision-api integration test would require mocking, deferred to W4 unless
 * we add a dev-time integration runner against the real DS-2CD3T67SWDV3-L on LAN.
 */

import { Agent, Dispatcher, fetch, request } from "undici";
import { EventEmitter } from "node:events";
import { randomBytes } from "node:crypto";
import { buildResponse, parseChallenge, type DigestChallenge } from "./hikvision-digest.js";
import { AlertStreamParser, type AlertStreamEvent } from "./hikvision-alertstream.js";

/** Re-export for callers. */
export type { AlertStreamEvent as HikvisionEventPacket };

/** UniFi-shape event packet. HBUP code accesses `.action`, `.header`, `.payload`,
 *  `.length`. We adapt our alertStream events into this shape in events.ts. */
export interface ProtectEventPacket {

  action: {
    action?: string;
    id?: string;
    modelKey?: string;
    newUpdateId?: string;
  };
  header: {
    id: string;
    modelKey: string;
    action?: string;
    recordId?: string;
    /** HBUP-internal marker that this packet is a full bootstrap refresh. */
    hbupBootstrap?: boolean;
    [key: string]: unknown;
  };
  payload: ProtectEventAdd | Record<string, unknown>;
  length?: number;
}

/** UniFi smart-detect / motion event payload. We use this as a permissive shape
 *  that holds whatever HBUP code reads from the event. Our adapter in events.ts
 *  fills relevant fields from Hikvision alertStream XML. Required string fields
 *  default to "" so HBUP `.includes(payload.type)` calls type-check without
 *  optional-chain. */
export interface ProtectEventAdd {

  type: string;
  start?: number;
  end?: number;
  score?: number;
  smartDetectTypes: string[];
  metadata?: ProtectEventMetadata;
  attributes?: Record<string, unknown>;
  resetAt?: number | null;
  duration?: number;
  doorbellSettings?: { allMessages?: unknown[] };
  text?: string;
  lcdMessage?: { type?: string; text?: string; resetAt?: number };
  ringSettings?: Record<string, unknown>;
  nvrMac?: string;
  name?: string;
  lastRing?: number;
  lastMotion?: number;
  id?: string;
  featureFlags?: Record<string, unknown>;
  cameraIds?: string[];
  camera?: string;
  cameraId?: string;
}

/** UniFi smart-detect metadata. Permissive shape. */
export interface ProtectEventMetadata {

  detectedThumbnails?: ProtectEventMetadataDetectedThumbnail[];
  smartDetectTypes?: string[];
  zone?: { name?: string };
  licensePlate?: { name?: string };
  detectedFace?: { name?: string };
  isVisitor?: boolean;
  type?: string;
  detectedAt?: number;

  // UniFi G4 Doorbell Pro Plus authentication metadata. Hikvision DS-KB has
  // analogous fingerprint/NFC reader hardware in some SKUs, but routes through
  // ISAPI access control endpoints, not the UniFi event metadata structure.
  // Kept here so HBUP doorbell.ts type-checks; runtime always undefined.
  fingerprint?: { ulpId?: string; [key: string]: unknown };
  nfc?: { ulpId?: string; nfcId?: string; [key: string]: unknown };

  [key: string]: unknown;
}

/** Compatibility alias — existing HBUP code expects this name for camera config. */
export type ProtectCameraConfig = HikvisionCameraConfig;

/** Compatibility alias for NVR config. */
export type ProtectNvrConfig = HikvisionNvrConfig;

/** Compatibility alias for the API class (HBUP uses `ProtectApi`). */
export type ProtectApi = HikvisionApi;

/** Compatibility shim for UniFi camera channel config (we don't expose channels[]).
 *
 *  Required fields populated with sensible defaults so HBUP-derived code reading
 *  `channel.bitrate`, `channel.fps`, etc. doesn't need optional-chain checks. */
export interface ProtectCameraChannelConfig {
  id: number;
  isRtspEnabled: boolean;
  rtspAlias?: string;
  videoCodec?: string;
  width: number;
  height: number;
  fps: number;
  bitrate: number;
  name: string;
  enabled: boolean;
  idrInterval: number;
  maxBitrate: number;
  minBitrate: number;
  maxClientAdaptiveBitRate?: number;
  minClientAdaptiveBitRate?: number;
}

/** Catch-all DeepPartial<T> — UniFi types use this; we re-export. */
export type DeepPartial<T> = T extends object ? { [P in keyof T]?: DeepPartial<T[P]> } : T;

/** Stub for UniFi smart-detect thumbnail attribute (color / vehicleType / ...). */
export interface ProtectEventMetadataDetectedAttribute {
  val?: string;
  confidence?: number;
  [key: string]: unknown;
}

/** Stub for UniFi smart-detect thumbnail metadata. */
export interface ProtectEventMetadataDetectedThumbnail {
  type?: string;
  thumbnailId?: string;
  detectedAt?: number;
  cropX?: number;
  cropY?: number;
  cropWidth?: number;
  cropHeight?: number;
  name?: string;
  confidence?: number;
  attributes?: {
    color?: ProtectEventMetadataDetectedAttribute;
    vehicleType?: ProtectEventMetadataDetectedAttribute;
    [key: string]: ProtectEventMetadataDetectedAttribute | undefined;
  };
  [key: string]: unknown;
}


/** Compatibility shim — UniFi LCD doorbell message. Hikvision doorbells don't have LCD. */
export interface ProtectCameraLcdMessageConfig {
  type?: string;
  text?: string;
  duration?: number;
  resetAt?: number | null;
  [key: string]: unknown;
}

/** Compatibility shim — UniFi chime config. Hikvision has no equivalent device.
 *  Required fields populated as defaults so HBUP doorbell.ts can iterate
 *  `bootstrap.chimes[].cameraIds.includes(...)` and `chime.ringSettings[]`
 *  without optional-chain. Runtime: bootstrap.chimes is always [].  */
export interface ProtectChimeRingSettings {
  cameraId: string;
  volume: number;
  [key: string]: unknown;
}

export interface ProtectChimeConfig {
  id: string;
  name: string;
  mac: string;
  modelKey: string;
  cameraIds: string[];
  ringSettings: ProtectChimeRingSettings[];
  speakerTrackList: Record<string, unknown>[];
  volume: number;
  isLightDarkSupported: boolean;
  nvrMac: string;
  [key: string]: unknown;
}

/** Compatibility shim — UniFi known device CONFIG types. UniFi originally was
 *  `ProtectCameraConfig | ProtectChimeConfig | ProtectLightConfig | ...`. On
 *  Hikvision we have only camera + NVR; events.ts uses this as the generic
 *  bound for `updateUfp<T>(ufp: T, payload)`. */
export type ProtectKnownDeviceTypes = HikvisionCameraConfig | HikvisionNvrConfig;

/** Compatibility shim for UniFi WebSocket livestream class.
 *
 *  Hikvision uses RTSP (via FfmpegLivestreamProcess from homebridge-plugin-utils),
 *  not WebSocket. This type exists only so livestream.ts / timeshift.ts type-check
 *  during the W3 fork phase. Code branches that construct/use ProtectLivestream are
 *  dead-code in this plugin and will be deleted in W4. */
export interface ProtectLivestreamStartOptions {
  chunkSize?: number;
  emitTimestamps?: boolean;
  lens?: number;
  requestId?: string;
  segmentLength?: number;
}

export interface ProtectLivestream {
  start(cameraId: string, channel: number, options?: ProtectLivestreamStartOptions): Promise<boolean>;
  stop(): void;
  on(event: string, listener: (...args: unknown[]) => void): this;
  off(event: string, listener: (...args: unknown[]) => void): this;
  removeAllListeners(event?: string): this;
  initSegment: Buffer | null;
  segmentLength: number;
  isStarted: boolean;
  getInitSegment(): Promise<Buffer | null>;
  [key: string]: unknown;
}

/** Constructor input for `HikvisionApi`. */
export interface HikvisionApiConfig {

  host: string;
  port?: number;             // Default 80
  username: string;
  password: string;
  useHttps?: boolean;        // Default false
  rtspPort?: number;         // Default 554
  rtspPathTemplate?: string; // Default "/Streaming/Channels/{ch}01"
  timeoutMs?: number;        // Default 8000
}

/** Result of a successful `login()` / `deviceInfo()` call.
 *
 * Field names mirror Hikvision ISAPI XML schema. UniFi-shape compatibility fields
 * added at the bottom for HBUP-derived code (mostly undefined at runtime). */
export interface HikvisionNvrConfig {

  // ─── Hikvision native ──

  deviceName: string;
  deviceID: string;
  deviceDescription: string;
  deviceLocation: string;
  systemContact: string;
  model: string;
  serialNumber: string;
  macAddress: string;
  firmwareVersion: string;
  firmwareReleasedDate?: string;
  encoderVersion: string;
  encoderReleasedDate?: string;
  bootVersion?: string;
  bootReleasedDate?: string;
  hardwareVersion?: string;
  deviceType: string;        // "IPCamera" / "NVR" / "DVR"
  telecontrolID?: string;

  /** Number of video input channels reported. NVR > 0 with N cameras attached;
   *  IPC == 1 (itself). */
  videoInputPortNum: number;

  // ─── UniFi-shape compat (REQUIRED, HBUP code accesses without ?.) ──

  /** UniFi MAC of the controller. Map to our macAddress. */
  mac: string;

  /** UniFi NVR id. */
  id: string;

  /** UniFi display name. Map to our deviceName. HBUP code reads `nvr.ufp.name`. */
  name: string;

  /** UniFi market name (model display string). Map to our model. HBUP code
   *  uses `nvr.ufp.marketName` as a fallback for display. */
  marketName: string;

  /** Hardware revision string for HomeKit AccessoryInformation. UniFi-shape:
   *  required; we map from our hardwareVersion. */
  hardwareRevision: string;

  /** UniFi controller's `type` field — referenced by setInfo() for display. */
  type: string;

  /** UniFi controller hostname / IP. We populate from constructor host. */
  host: string;

  /** UniFi version (e.g. "7.0.107"). Map to firmwareVersion. */
  version: string;

  /** UniFi NVR ports. */
  ports: { rtsp: number; rtsps: number; http: number; https: number };

  /** UniFi system info (CPU/mem/storage). */
  systemInfo: { cpu: { averageLoad: number; temperature: number }; memory: { available: number; total: number; free: number }; storage: { available: number; total: number; used: number; type: string } };

  /** UniFi doorbell global settings. UniFi NVR allows users to configure custom
   *  doorbell screen messages globally. Hikvision has no equivalent. Kept here
   *  so HBUP doorbell.ts type-checks; runtime values are empty arrays. */
  doorbellSettings: {
    defaultMessageResetTimeoutMs: number;
    allMessages: { type: string; text: string; [key: string]: unknown }[];
    customMessages?: string[];
  };

  /** UniFi uptime since timestamp. */
  upSince: number;

  /** Catch-all. */
  [key: string]: unknown;
}

/** Build a fully-default HikvisionNvrConfig with UniFi-shape compat defaults. */
export function defaultNvrConfig(overrides: Partial<HikvisionNvrConfig> & { deviceName: string; macAddress: string; firmwareVersion: string; deviceType: string; videoInputPortNum: number; host: string }): HikvisionNvrConfig {

  return {

    // Defaults for fields NOT supplied by caller.
    deviceID: "",
    deviceDescription: "",
    deviceLocation: "",
    systemContact: "",
    model: "",
    serialNumber: "",
    encoderVersion: "",

    // UniFi-shape required compat defaults
    mac: overrides.macAddress,
    id: overrides.serialNumber ?? overrides.deviceID ?? "",
    name: overrides.deviceName,
    marketName: overrides.model ?? overrides.deviceType ?? "",
    hardwareRevision: overrides.hardwareVersion ?? "",
    type: overrides.deviceType,
    version: overrides.firmwareVersion,
    ports: { rtsp: 554, rtsps: 7441, http: 80, https: 443 },
    systemInfo: {

      cpu: { averageLoad: 0, temperature: 0 },
      memory: { available: 0, total: 0, free: 0 },
      storage: { available: 0, total: 0, used: 0, type: "unknown" },
    },
    doorbellSettings: { defaultMessageResetTimeoutMs: 60000, allMessages: [] },
    upSince: Date.now(),

    // Caller-supplied fields override defaults (deviceName / macAddress /
    // firmwareVersion / deviceType / videoInputPortNum / host all here).
    ...overrides,
  };
}

/** Per-channel info from `/ISAPI/ContentMgmt/InputProxy/channels` (NVR) or
 *  synthesized from `deviceInfo` (single IPC).
 *
 *  Includes UniFi-shape compatibility fields (all optional) so HBUP-derived code
 *  type-checks. None of these UniFi fields are populated at runtime by our ISAPI
 *  layer — code paths that read them will see undefined and fall through. They'll
 *  be progressively removed in W4 as we audit each device class. */
export interface HikvisionCameraConfig {

  // ─── Hikvision native fields ─────────────────────────────────────

  /** Channel ID as string (e.g. "1", "2"). UniFi-shape: HBUP-derived code
   *  treats device ids as opaque string UUIDs throughout. We keep the same
   *  type so HBUP code compiles cleanly. Use `Number(id)` when an actual
   *  channel number is needed for ISAPI URLs. */
  id: string;

  /** Display name. */
  name: string;

  /** Online state. */
  online: boolean;

  /** Source IP if proxied via NVR; otherwise own IP. */
  sourceInputPortDescriptor?: {
    ipAddress?: string;
    managePortNo?: number;
    srcInputPort?: number;
  };

  /** Model (best-effort; from deviceInfo for IPC, from NVR's view for NVR-attached). */
  model?: string;

  /** MAC. UniFi-shape: required (empty string when unknown). HBUP code uses
   *  this as an opaque device identifier in many places without `?.`. */
  mac: string;

  // ─── UniFi-shape compat fields (REQUIRED with sensible defaults populated at
  //     runtime by hikvision-api.ts; HBUP code accesses them without `?.`) ──

  /** UniFi capability flags. We populate empty defaults so HBUP code's
   *  `cam.featureFlags.isDoorbell` works without optional chaining. */
  featureFlags: {

    audio: string[];
    audioCodecs: string[];
    canAdjustIrLeds: boolean;
    canMagicZoom: boolean;
    canOpticalZoom: boolean;
    canTouchFocus: boolean;
    hasAec: boolean;
    hasAutoICROnly: boolean;
    hasBluetooth: boolean;
    hasChime: boolean;
    hasExternalIr: boolean;
    hasFingerprintSensor: boolean;
    hasFlash: boolean;
    hasHdr: boolean;
    hasInfrared: boolean;
    hasLcdScreen: boolean;
    hasLdc: boolean;
    hasLedIr: boolean;
    hasLedStatus: boolean;
    hasLineCrossing: boolean;
    hasLineCrossingCounting: boolean;
    hasLineIn: boolean;
    hasLuxCheck: boolean;
    hasIcrSensitivity: boolean;
    hasMic: boolean;
    hasMotionZones: boolean;
    hasNfc: boolean;
    hasPackageCamera: boolean;
    hasPanTilt: boolean;
    hasPrivacyMask: boolean;
    hasRtc: boolean;
    hasSdCard: boolean;
    hasSmartDetect: boolean;
    hasSpeaker: boolean;
    hasTamperDetection: boolean;
    hasWifi: boolean;
    hotplug: { audio: boolean; standaloneAdoption: boolean; video: boolean };
    isDoorbell: boolean;
    isPtz: boolean;
    motionAlgorithms: string[];
    privacyMaskCapability: { maxMasks: number; rectangleOnly: boolean };
    smartDetectAudioTypes: string[];
    smartDetectTypes: string[];
    supportNfc: boolean;
    videoCodecs: string[];
    videoModeMaxFps: number[];
    videoModes: string[];

    /** Catch-all for any HBUP-referenced feature flag we haven't enumerated. */
    [key: string]: unknown;
  };

  modelKey: string;
  videoCodec: string;
  recordingSettings: { mode: string; prePaddingSecs: number; postPaddingSecs: number };
  marketName: string;
  lcdMessage: { type: string; text: string; resetAt: number };
  ispSettings: { irLedMode: string; irLedLevel: number; isLockColorMode: boolean; icrCustomValue: number };
  channels: ProtectCameraChannelConfig[];
  talkbackSettings: { typeFmt: string; samplingRate: number; channels: number; bindAddr: string; bindPort: number };
  isAdoptedByOther: boolean;
  isAdopted: boolean;
  chimeDuration: number;
  ledSettings: { isEnabled: boolean };

  // Doorbell-specific
  doorbellMessages: unknown[];
  features: Record<string, unknown>;

  // Smart detect zone metadata
  smartDetectZones: unknown[];
  smartDetectLines: unknown[];

  // Recording / state
  state: string;
  type: string;
  uptime: number;
  lastSeen: number;
  isMicEnabled: boolean;
  micVolume: number;
  pirSettings: Record<string, unknown>;
  ledIrLevel: number;
  hdrMode: boolean;
  videoMode: string;
  isMotionDetected: boolean;
  isHidden: boolean;
  isProbingForWifi: boolean;
  hasSpeaker: boolean;
  speakerSettings: Record<string, unknown>;

  // Connection state / firmware metadata (UniFi-shape required strings/booleans
  // so HBUP code reading these without `?.` type-checks):
  isConnected: boolean;
  hardwareRevision: string;
  firmwareVersion: string;
  upSince: number;
  isAdopting: boolean;

  // UniFi smart-detect / Access / event metadata (always disabled on Hikvision):
  isThirdPartyCamera: boolean;
  isAdoptedByAccessApp: boolean;
  isPairedWithAiPort: boolean;
  smartDetectSettings: { enableTamperDetection?: boolean; [key: string]: unknown };
  accessDeviceMetadata?: { featureFlags?: { supportUnlock?: boolean; [key: string]: unknown }; [key: string]: unknown };
  lastMotion: number;
  lastRing: number;
  connectionHost: string;

  // UniFi doorbell-specific (Hikvision DS-KB analogues exist but route via ISAPI):
  enableNfc: boolean;

  /** Catch-all for anything UniFi-specific I haven't enumerated. */
  [key: string]: unknown;
}

/** Build a default-populated `featureFlags` object for a Hikvision camera.
 *
 *  All UniFi-specific capability flags default to `false` / empty arrays so HBUP
 *  code branches into the "not supported" path naturally. yzj-W4 will set specific
 *  flags based on Hikvision capability probes (e.g. `hasPanTilt` for PTZ models). */
export function defaultFeatureFlags(): HikvisionCameraConfig["featureFlags"] {

  return {

    // Hikvision IPCs (DS-2CD-* / DS-KB-* / DS-2DE-*) all have built-in mic by
    // default. Stream 101's <Audio><enabled>true</enabled> with G.711 alaw is
    // standard. We default mic on; HBUP `Disable.Audio` feature option lets
    // users opt out. ACI codecs match what Hikvision's RTSP feed supports.
    audio: [ "talk" ],
    audioCodecs: [ "aac", "g711a", "g711u" ],
    canAdjustIrLeds: false,
    canMagicZoom: false,
    canOpticalZoom: false,
    canTouchFocus: false,
    hasAec: false,
    hasAutoICROnly: false,
    hasBluetooth: false,
    hasChime: false,
    hasExternalIr: false,
    hasFingerprintSensor: false,
    hasFlash: false,
    hasHdr: false,
    hasInfrared: false,
    hasLcdScreen: false,
    hasLdc: false,
    hasLedIr: false,
    hasLedStatus: false,
    hasLineCrossing: false,
    hasLineCrossingCounting: false,
    hasLineIn: false,
    hasLuxCheck: false,
    hasIcrSensitivity: false,
    hasMic: true,
    hasMotionZones: false,
    hasNfc: false,
    hasPackageCamera: false,
    hasPanTilt: false,
    hasPrivacyMask: false,
    hasRtc: false,
    hasSdCard: false,
    hasSmartDetect: false,
    hasSpeaker: false,
    hasTamperDetection: false,
    hasWifi: false,
    hotplug: { audio: false, standaloneAdoption: false, video: false },
    isDoorbell: false,
    isPtz: false,
    motionAlgorithms: [],
    privacyMaskCapability: { maxMasks: 0, rectangleOnly: false },
    smartDetectAudioTypes: [],
    smartDetectTypes: [],
    supportNfc: false,
    videoCodecs: [ "h264" ],
    videoModeMaxFps: [],
    videoModes: [],
  };
}

/** Build a fully-default HikvisionCameraConfig. Use this as base for synthesizing
 *  IPC-as-single-channel or filling NVR channel info gaps. */
export function defaultCameraConfig(overrides: Partial<HikvisionCameraConfig> & { id: string; name: string; online: boolean }): HikvisionCameraConfig {

  return {

    // UniFi-shape required defaults (caller can override via spread)
    mac: "",
    featureFlags: defaultFeatureFlags(),
    modelKey: "camera",
    videoCodec: "h264",
    recordingSettings: { mode: "always", prePaddingSecs: 0, postPaddingSecs: 0 },
    marketName: overrides.model ?? "",
    lcdMessage: { type: "", text: "", resetAt: 0 },
    ispSettings: { irLedMode: "auto", irLedLevel: 0, isLockColorMode: false, icrCustomValue: 0 },
    channels: [],
    talkbackSettings: { typeFmt: "", samplingRate: 8000, channels: 1, bindAddr: "0.0.0.0", bindPort: 0 },
    isAdoptedByOther: false,
    isAdopted: true,
    chimeDuration: 0,
    ledSettings: { isEnabled: false },
    doorbellMessages: [],
    features: {},
    smartDetectZones: [],
    smartDetectLines: [],
    state: overrides.online ? "CONNECTED" : "DISCONNECTED",
    type: "camera",
    uptime: 0,
    lastSeen: Date.now(),
    isMicEnabled: false,
    micVolume: 0,
    pirSettings: {},
    ledIrLevel: 0,
    hdrMode: false,
    videoMode: "default",
    isMotionDetected: false,
    isHidden: false,
    isProbingForWifi: false,
    hasSpeaker: false,
    speakerSettings: {},
    isConnected: overrides.online ?? false,
    hardwareRevision: "",
    firmwareVersion: "",
    upSince: 0,
    isAdopting: false,
    isThirdPartyCamera: false,
    isAdoptedByAccessApp: false,
    isPairedWithAiPort: false,
    smartDetectSettings: { enableTamperDetection: false },
    lastMotion: 0,
    lastRing: 0,
    connectionHost: "",
    enableNfc: false,

    // Apply any caller-supplied overrides on top.
    ...overrides,
  };
}

/** Bootstrap data — what the platform consumes after `login()`.
 *
 *  Modeled to roughly mirror what HBUP's `ufpApi.bootstrap` provides. UniFi-only
 *  device categories (chimes/lights/liveviews/sensors/viewers) included as empty
 *  arrays so HBUP-derived `bootstrap[category + 's']` access type-checks. */
export interface HikvisionBootstrap {

  nvr: HikvisionNvrConfig;
  cameras: HikvisionCameraConfig[];

  // UniFi-shape (always empty on Hikvision; required so HBUP code spreads them
  // without optional-chain checks):
  chimes: ProtectChimeConfig[];
  lights: unknown[];
  liveviews: unknown[];
  sensors: unknown[];
  viewers: unknown[];

  /** Allow dynamic indexing (HBUP uses `bootstrap[category + "s"]`). */
  [key: string]: unknown;
}

/** Errors that consumers of `HikvisionApi` should handle distinctly. */
export class HikvisionAuthError extends Error {

  /** Hikvision firmware locks the account after ~7 bad attempts. Surface remaining seconds. */
  public lockoutRemainingSec?: number;

  constructor(message: string, lockoutRemainingSec?: number) {

    super(message);
    this.name = "HikvisionAuthError";
    this.lockoutRemainingSec = lockoutRemainingSec;
  }
}

/** HBUP-compat — UniFi ProtectApi accepts a logger-shaped object. */
export interface ProtectLoggingShim {
  debug?: (message: string, ...args: unknown[]) => void;
  error?: (message: string, ...args: unknown[]) => void;
  info?: (message: string, ...args: unknown[]) => void;
  warn?: (message: string, ...args: unknown[]) => void;
}

export class HikvisionApi extends EventEmitter {

  public host: string;
  public port: number;
  public user: string;
  public password: string;
  public useHttps: boolean;
  public rtspPort: number;
  public rtspPathTemplate: string;
  public timeoutMs: number;

  /** UniFi rate-limit flag. Hikvision doesn't throttle ISAPI like UniFi does, so always false.
   *  Kept for HBUP code-path compatibility. */
  public readonly isThrottled: boolean = false;

  /** Optional logger surface — populated when constructed via `new ProtectApi(log)`
   *  HBUP-style. Internal code logs via `this.log?.warn(...)` only. */
  public log?: ProtectLoggingShim;

  private bootstrapCache: HikvisionBootstrap | null = null;
  private digestState: DigestChallenge | null = null;
  private nc = 0;
  private dispatcher: Dispatcher;
  private streamDispatcher: Dispatcher;

  /** AbortController for the active alertStream long-poll. Set by
   *  `startEventBridge()`, cleared by `stopEventBridge()` / `logout()`. */
  private alertStreamAbort: AbortController | null = null;

  /** Constructor accepts either:
   *  - `HikvisionApiConfig`     (our preferred, fully populated form)
   *  - `ProtectLoggingShim`     (HBUP form — host/user/password set by `login()`)
   *  - nothing                  (everything set later)
   */
  constructor(configOrLog?: HikvisionApiConfig | ProtectLoggingShim) {

    super();

    // Detect HBUP logger-only form: object missing `host`.
    const isConfig = configOrLog && typeof configOrLog === "object" && "host" in configOrLog && typeof (configOrLog as HikvisionApiConfig).host === "string";

    if(isConfig) {

      const config = configOrLog as HikvisionApiConfig;

      this.host = config.host;
      this.port = config.port ?? 80;
      this.user = config.username;
      this.password = config.password;
      this.useHttps = config.useHttps ?? false;
      this.rtspPort = config.rtspPort ?? 554;
      this.rtspPathTemplate = config.rtspPathTemplate ?? "/Streaming/Channels/{ch}01";
      this.timeoutMs = config.timeoutMs ?? 8000;
    } else {

      // HBUP logger-only / empty form. Populate via login(host, user, pass).
      this.host = "";
      this.port = 80;
      this.user = "";
      this.password = "";
      this.useHttps = false;
      this.rtspPort = 554;
      this.rtspPathTemplate = "/Streaming/Channels/{ch}01";
      this.timeoutMs = 8000;

      if(configOrLog) {

        this.log = configOrLog as ProtectLoggingShim;
      }
    }

    // Self-signed certs accepted (Hikvision web certs are self-signed by default).
    this.dispatcher = new Agent({

      headersTimeout: this.timeoutMs,
      bodyTimeout: this.timeoutMs,
      connect: { rejectUnauthorized: false },
    });

    // Separate dispatcher for long-poll alertStream: NO body timeout so the
    // connection stays open during quiet periods between Hikvision events.
    // Hikvision keep-alives are infrequent (~30s+); the regular 8s bodyTimeout
    // on `dispatcher` would terminate alertStream before keep-alive arrives.
    this.streamDispatcher = new Agent({

      headersTimeout: this.timeoutMs,
      bodyTimeout: 0,                 // no timeout — long-poll
      connect: { rejectUnauthorized: false },
      keepAliveTimeout: 60_000,
      keepAliveMaxTimeout: 600_000,
    });
  }

  /** HBUP-compat alias — `name` getter returns NVR name from cached bootstrap. */
  public get name(): string {

    return this.bootstrapCache?.nvr.deviceName ?? this.host;
  }

  /** HBUP-compat — alias for `login()` that doesn't throw on transient errors. */
  public async getBootstrap(): Promise<boolean> {

    try {

      await this.login();

      return true;
    } catch {

      return false;
    }
  }

  /** HBUP-compat — generic HTTP retrieve. UniFi uses this for /api/system/reboot etc.
   *  Returns a Response-like wrapper carrying `statusCode`, plus `body` so HBUP
   *  call sites that read JSON (`(await response.body.json())`) work. */
  public async retrieve(url: string, options: { method?: string; body?: Buffer | string } = {}): Promise<{ ok: boolean; status: number; statusCode: number; body: { json(): Promise<unknown>; text(): Promise<string>; dump(): Promise<void> } }> {

    const u = new URL(url);
    const method = options.method ?? "GET";
    const response = await this.request(method, u.pathname + u.search, options.body);

    const code = response.statusCode;

    return {

      ok: code >= 200 && code < 300,
      status: code,
      statusCode: code,
      body: {

        json: () => response.body.json(),
        text: () => response.body.text(),
        dump: () => response.body.dump(),
      },
    };
  }

  /** HBUP-compat — UniFi method to mutate device config. We stub as no-op for now;
   *  W4 Hikvision equivalents are per-feature ISAPI PUT (motion regions, IR mode etc).
   *  Accepts any device config (camera/NVR/chime) since HBUP doorbell.ts also
   *  calls this on chimes; on Hikvision the chime path is dead. */
  public async updateDevice<T extends HikvisionCameraConfig | HikvisionNvrConfig | ProtectChimeConfig>(_device: T, _payload: unknown): Promise<T | null> {

    return null;
  }

  /** HBUP-compat — UniFi method that ensures RTSP is enabled on a camera and
   *  returns the updated config. On Hikvision RTSP is always enabled at
   *  `/Streaming/Channels/{ch}01`, so we return the device unchanged. */
  public async enableRtsp(device: HikvisionCameraConfig): Promise<HikvisionCameraConfig> {

    return device;
  }

  /** HBUP-compat — UniFi method that maps Response → bool.
   *
   *  Accepts either a Response-like object with `statusCode`/`status` or a raw
   *  numeric status. HBUP code uses both call shapes interchangeably. */
  public responseOk(response: { statusCode?: number; status?: number } | number | null | undefined): boolean {

    if(response === null || response === undefined) {

      return false;
    }

    const code = typeof response === "number" ? response : (response.statusCode ?? response.status ?? 0);

    return code >= 200 && code < 300;
  }

  /** HBUP-compat — UniFi method to fetch a JPEG snapshot from the controller.
   *
   *  On Hikvision the ISAPI `/Streaming/channels/{ch}/picture` endpoint returns
   *  HTTP 503 "Device Busy" when an alertStream long-poll is active (which is
   *  always, in our normal operation). Production snapshots therefore go
   *  through the RTSP keyframe extraction path in hikvision-snapshot.ts.
   *  This method exists only as a fall-through for HBUP code that calls
   *  `ufpApi.getSnapshot()` after RTSP fails — we return null so the caller
   *  uses its cached snapshot. W4 may implement an actual ISAPI fetch with
   *  alertStream pause/resume around it. */
  public async getSnapshot(_device: HikvisionCameraConfig, _options?: { height?: number; width?: number; usePackageCamera?: boolean }): Promise<Buffer | null> {

    return null;
  }

  /** HBUP-compat — UniFi method that returns a WebSocket livestream binding.
   *
   *  Hikvision has no equivalent. Plugin code that reaches this fall-through
   *  branch (e.g. `Debug.Video.HKSV.UseRtsp` feature disabled, which is the
   *  HBUP default) should be replaced by RTSP+ffmpeg in W4. We return a
   *  no-op stub that satisfies the ProtectLivestream interface so call sites
   *  type-check, and `start()` always reports failure to push consumers
   *  toward the RTSP code path. */
  public createLivestream(): ProtectLivestream {

    return {

      start: async (): Promise<boolean> => false,
      stop: (): void => undefined,
      on: function(): ProtectLivestream { return this; },
      off: function(): ProtectLivestream { return this; },
      removeAllListeners: function(): ProtectLivestream { return this; },
      initSegment: null,
      segmentLength: 0,
      isStarted: false,
      getInitSegment: async (): Promise<Buffer | null> => null,
    } as ProtectLivestream;
  }

  /** HBUP-compat — UniFi method to build endpoint URL. We adapt to ISAPI. */
  public getApiEndpoint(_endpoint: string): string {

    return this.baseUrl;
  }

  /** HBUP-compat — UniFi method that returns a WebSocket URL for talkback /
   *  events. Hikvision uses HTTP long-poll alertStream + ISAPI two-way audio
   *  endpoints, not WebSockets. Returning null disables HBUP code paths that
   *  expect a WS endpoint (notably the talkback path in hikvision-stream.ts).
   *  W4 may implement a real talkback strategy via FfmpegRecording's RTSP
   *  audio backchannel + ISAPI `/Streaming/channels/{ch}/twoWayAudio`. */
  public async getWsEndpoint(_kind: string, _params?: URLSearchParams): Promise<string | null> {

    return null;
  }

  /** Base URL (no trailing slash). */
  public get baseUrl(): string {

    const scheme = this.useHttps ? "https" : "http";

    return `${scheme}://${this.host}:${this.port}`;
  }

  /** RTSP URL with credentials embedded. NOT for browser display — see `rtspUrlRedacted`. */
  public rtspUrl(channelId = 1): string {

    const path = this.rtspPathTemplate.replace("{ch}", String(channelId));

    return `rtsp://${encodeURIComponent(this.user)}:${encodeURIComponent(this.password)}` +
           `@${this.host}:${this.rtspPort}${path}`;
  }

  /** RTSP URL with creds masked — safe to log / display in UI. */
  public rtspUrlRedacted(channelId = 1): string {

    const path = this.rtspPathTemplate.replace("{ch}", String(channelId));

    return `rtsp://***:***@${this.host}:${this.rtspPort}${path}`;
  }

  /** Cached bootstrap (NVR + cameras). Populated by `login()` / `getBootstrap()`. */
  public get bootstrap(): HikvisionBootstrap | null {

    return this.bootstrapCache;
  }

  /** Verify credentials work + fetch deviceInfo + cameras list.
   *
   *  Mirrors HBUP's `login()` semantics: throws on credentials error, populates
   *  `bootstrap` cache. Accepts optional (host, user, password) for HBUP-style
   *  call sites where the API was constructed with logger-only.
   *
   *  @returns The bootstrap data on success.
   *  @throws HikvisionAuthError on credentials/lockout.
   *  @throws Error on network/protocol issues.
   */
  public async login(host?: string, user?: string, password?: string): Promise<HikvisionBootstrap> {

    if(host !== undefined) {

      this.host = host;
    }

    if(user !== undefined) {

      this.user = user;
    }

    if(password !== undefined) {

      this.password = password;
    }

    const nvr = await this.deviceInfo();
    const cameras = await this.getCameras(nvr);

    this.bootstrapCache = { nvr, cameras, chimes: [], lights: [], liveviews: [], sensors: [], viewers: [] };

    return this.bootstrapCache;
  }

  /** GET /ISAPI/System/deviceInfo with auto Digest auth + new firmware fallback path.
   *
   *  Some old firmware lacks the `/ISAPI/` prefix and requires `/System/deviceInfo`. */
  public async deviceInfo(): Promise<HikvisionNvrConfig> {

    let xml: string | null = null;

    for(const uri of [ "/ISAPI/System/deviceInfo", "/System/deviceInfo" ]) {

      const response = await this.request("GET", uri);

      if(response.statusCode === 200) {

        xml = await response.body.text();

        break;
      }

      if(response.statusCode === 404) {

        // Try fallback path.
        await response.body.dump();

        continue;
      }

      const text = await response.body.text();

      throw new Error(`deviceInfo HTTP ${response.statusCode}: ${text.slice(0, 200)}`);
    }

    if(xml === null) {

      throw new Error("deviceInfo not found at /ISAPI/ or legacy / paths");
    }

    return parseDeviceInfo(xml, this.host);
  }

  /** Enumerate cameras (channels). For NVR: `/ContentMgmt/InputProxy/channels`.
   *  For single IPC (videoInputPortNum == 1): synthesize one camera from
   *  deviceInfo. In both cases we then probe `/ISAPI/Streaming/channels` to
   *  populate per-channel stream profiles (resolution / codec / bitrate / fps),
   *  which HBUP business code reads via `camera.channels[]`. */
  public async getCameras(nvr: HikvisionNvrConfig): Promise<HikvisionCameraConfig[]> {

    let cameras: HikvisionCameraConfig[];

    // Single IPC short-circuit. We use `nvr.name` (which the NVR layer sets
    // to the user's `config.controllers[].name` if provided, falling back to
    // `nvr.deviceName`) so a meaningful "客厅摄像头" shows up in HomeKit
    // instead of the firmware default "IP CAMERA".
    if(nvr.videoInputPortNum <= 1 && /IPCamera|IP camera|IPC|IPDome/i.test(nvr.deviceType)) {

      cameras = [defaultCameraConfig({

        id: "1",
        name: nvr.name || nvr.deviceName || nvr.model || `Camera ${nvr.serialNumber}`,
        online: true,
        model: nvr.model,
        mac: nvr.macAddress,
        // Single IPC = camera and NVR share the same physical device, so
        // propagate the factory serial / hardware / firmware metadata down.
        serialNumber: nvr.serialNumber,
        hardwareRevision: nvr.hardwareVersion,
        firmwareVersion: nvr.firmwareVersion,
      })];
    } else {

      // NVR path.
      const response = await this.request("GET", "/ISAPI/ContentMgmt/InputProxy/channels");

      if(response.statusCode !== 200) {

        // Fallback: synthesize from videoInputPortNum.
        await response.body.dump();
        cameras = [];

        for(let i = 1; i <= nvr.videoInputPortNum; i++) {

          cameras.push(defaultCameraConfig({ id: String(i), name: `Channel ${i}`, online: true }));
        }
      } else {

        const xml = await response.body.text();

        cameras = parseChannelList(xml);
      }
    }

    // Populate per-camera stream profiles. Hikvision exposes mainstream as
    // channel <inputId>01, substream as <inputId>02, third stream as <inputId>03
    // (e.g. ch1 → 101/102 ; ch2 → 201/202). We probe streams 1 and 2 only —
    // many cameras' 3rd stream is "Smart Codec" or H.265+ which has broken
    // RTSP descriptors (resolution=none, ffmpeg fails with "Invalid data").
    // If users need stream 3 they can extend later via a config option.
    for(const camera of cameras) {

      const inputId = parseInt(camera.id, 10) || 1;
      const profiles: ProtectCameraChannelConfig[] = [];

      for(const sub of [ 1, 2 ]) {

        const streamId = (inputId * 100) + sub;

        try {

          // eslint-disable-next-line no-await-in-loop
          const profile = await this.getStreamingChannel(streamId);

          if(profile) {

            profiles.push(profile);
          }
        } catch {
          // Probe failures are expected for non-existent profiles. Silently skip.
        }
      }

      camera.channels = profiles;
      // Convenience: if at least one profile reports a codec, surface it on
      // the camera-level field too (HBUP camera.ts reads ufp.videoCodec).
      camera.videoCodec = profiles[0]?.videoCodec ?? camera.videoCodec;
    }

    return cameras;
  }

  /** Probe `/ISAPI/Streaming/channels/<id>` and parse it into a
   *  ProtectCameraChannelConfig (UniFi-shape) so HBUP camera.ts can iterate
   *  channels[] without code changes. Returns null on non-200 / parse failure. */
  public async getStreamingChannel(channelId: number): Promise<ProtectCameraChannelConfig | null> {

    const response = await this.request("GET", `/ISAPI/Streaming/channels/${channelId}`);

    if(response.statusCode !== 200) {

      await response.body.dump();

      return null;
    }

    const xml = await response.body.text();

    // Top-level <enabled> on the StreamingChannel — multiple <enabled> in the
    // doc; we want the first under StreamingChannel root, which is the channel
    // master switch. Hikvision puts it before <Transport>.
    const enabled = (getTag(xml.split("<Transport>")[0] ?? xml, "enabled") ?? "true").toLowerCase() === "true";
    const codecRaw = (getTag(xml, "videoCodecType") ?? "h264").toLowerCase();
    const width = parseInt(getTag(xml, "videoResolutionWidth") ?? "0", 10);
    const height = parseInt(getTag(xml, "videoResolutionHeight") ?? "0", 10);

    // Hikvision reports maxFrameRate as fps×100 (e.g. 2500 = 25fps, 3000 = 30fps).
    const fpsRaw = parseInt(getTag(xml, "maxFrameRate") ?? "2500", 10);
    const fps = Math.max(1, Math.round(fpsRaw / 100));

    // Hikvision reports bitrate in kbps; UniFi/HBUP convention is bps.
    const bitrateKbps = parseInt(getTag(xml, "vbrUpperCap") ?? getTag(xml, "constantBitRate") ?? "2048", 10);
    const bitrate = bitrateKbps * 1000;

    // GoP length / IDR interval in milliseconds.
    const idrMs = parseInt(getTag(xml, "keyFrameInterval") ?? "2000", 10);

    const channelName = getTag(xml, "channelName") ?? `Channel ${channelId}`;

    return {

      id: channelId,
      isRtspEnabled: enabled,
      // rtspAlias holds the full Hikvision RTSP path. camera.ts URL builder
      // is overridden via overrideAddress / connectionHost to point at the
      // Hikvision device, then this alias is appended verbatim.
      rtspAlias: `Streaming/Channels/${channelId}`,
      videoCodec: /h\.?264/i.test(codecRaw) ? "h264" : (/h\.?265|hevc/i.test(codecRaw) ? "h265" : codecRaw),
      width,
      height,
      fps,
      bitrate,
      name: channelName,
      enabled,
      idrInterval: idrMs,
      maxBitrate: bitrate,
      minBitrate: Math.floor(bitrate / 4),
    };
  }

  /** Logout — best-effort. ISAPI sessions are stateless (HTTP Digest), so this is mainly
   *  about resetting our local state. */
  public logout(): void {

    this.stopEventBridge();
    this.digestState = null;
    this.nc = 0;
    this.bootstrapCache = null;
  }

  /** Reset internal state — called by HBUP-style consumers. */
  public reset(): void {

    this.logout();
  }

  /** Friendly device label for log lines. Permissive on input — accepts
   *  cam/nvr/null/string/undefined to satisfy HBUP-compat call patterns. */
  public getDeviceName(device: HikvisionCameraConfig | HikvisionNvrConfig | null | undefined,
    fallback?: string | null,
    full = false): string {

    if(device === null || device === undefined) {

      return fallback ?? "unknown";
    }

    if("model" in device && "macAddress" in device) {

      const nvr = device as HikvisionNvrConfig;

      return full ? `${nvr.deviceName} [${nvr.model}]` : (nvr.deviceName || fallback || nvr.model || "unknown");
    }

    const cam = device as HikvisionCameraConfig;

    return full ? `${cam.name} [ch${cam.id}]` : (cam.name || fallback || `Camera ${cam.id}`);
  }

  /** Start the alertStream → HBUP event-bus bridge.
   *
   *  HBUP code (events.ts) listens for "message" events on the API instance,
   *  expecting ProtectEventPacket-shaped payloads. We translate Hikvision
   *  AlertStreamEvent → ProtectEventPacket so the existing motion / smart-detect
   *  / doorbell pipelines fire without modification.
   *
   *  Hikvision motion event mapping:
   *    eventType: "VMD" / "linedetection" / "fielddetection" / "shelteralarm"
   *    eventState: "active" / "inactive"
   *    detectionTarget: "human" / "vehicle" / undefined
   *
   *  We emit two HBUP-shape events per Hikvision event:
   *    1. `update` on the camera config → triggers motion sensor in events.ts
   *       payload includes `lastMotion: <ms timestamp>` for active state
   *    2. `add` of an "event" record → triggers smart-detect handler when
   *       detectionTarget present (person/vehicle classification)
   *
   *  Reconnects automatically on stream errors (Hikvision often closes
   *  alertStream after ~5 minutes of inactivity).
   */
  public startEventBridge(): void {

    if(this.alertStreamAbort) {

      // Already running.
      return;
    }

    const abort = new AbortController();

    this.alertStreamAbort = abort;

    void (async (): Promise<void> => {

      while(!abort.signal.aborted) {

        try {

          for await(const event of this.eventStream(abort.signal)) {

            this.translateAlertEvent(event);
          }
        } catch(err) {

          if(abort.signal.aborted) {

            break;
          }

          // Reconnect after a short delay. Hikvision firmware sometimes drops
          // alertStream silently; we re-establish to keep motion events flowing.
          this.log?.warn?.("alertStream disconnected (%s), reconnecting in 5s", (err as Error).message ?? "unknown");

          await new Promise(resolve => setTimeout(resolve, 5000));
        }
      }
    })();
  }

  /** Stop the alertStream bridge. */
  public stopEventBridge(): void {

    this.alertStreamAbort?.abort();
    this.alertStreamAbort = null;
  }

  /** Translate one Hikvision AlertStreamEvent into HBUP-shape event packets and
   *  emit them via "message" so HikvisionEvents picks them up. */
  private translateAlertEvent(event: AlertStreamEvent): void {

    // Motion-class events the camera might emit. Hikvision uses different
    // eventType values for different detection algorithms; we treat them all
    // as motion-equivalent for the HomeKit motion sensor.
    const motionTypes = new Set([
      "VMD", "linedetection", "fielddetection", "regionEntrance", "regionExiting",
      "shelteralarm", "facedetection", "PIR", "AcuSense"
    ]);

    // Log non-heartbeat events at info level (heartbeats are videoloss/inactive
    // every ~5sec — noisy to log). Real motion / smart detect events are rare
    // enough to log each occurrence.
    if(event.eventType !== "videoloss") {

      this.log?.info?.("alertStream: %s state=%s ch=%s target=%s",
        event.eventType,
        event.eventState ?? "?",
        event.channelID ?? "?",
        event.detectionTarget ?? "-");
    }

    if(!motionTypes.has(event.eventType)) {

      return;
    }

    // alertStream is per-NVR not per-camera. Determine cameraId from channelID.
    const channelId = event.channelID ?? "1";
    // We use the NVR-level camera id as string (HikvisionCameraConfig.id is string).
    const cameraId = String(parseInt(channelId, 10) || 1);

    const isActive = (event.eventState ?? "active").toLowerCase() === "active";
    const now = Date.now();

    // 1) Update event with lastMotion → fires motion sensor.
    if(isActive) {

      this.emit("message", {

        action: "update",
        header: {
          action: "update",
          modelKey: "camera",
          id: cameraId,
        },
        payload: {
          lastMotion: now,
          isMotionDetected: true,
        },
      });
    } else {

      this.emit("message", {

        action: "update",
        header: {
          action: "update",
          modelKey: "camera",
          id: cameraId,
        },
        payload: {
          isMotionDetected: false,
        },
      });
    }

    // 2) Smart detection event with classification (when AcuSense classifies
    //    a target as human / vehicle). HBUP camera.ts:354 listens for
    //    smartDetectObject events with payload.smartDetectTypes[].
    if(isActive && event.detectionTarget) {

      // Map Hikvision detection targets to UniFi smartDetect types.
      // UniFi vocab: person / vehicle / animal / package / face / license_plate
      const targetMap: Record<string, string> = {

        human: "person",
        vehicle: "vehicle",
      };
      const smartType = targetMap[event.detectionTarget] ?? event.detectionTarget;

      this.emit("message", {

        action: "add",
        header: {
          action: "add",
          modelKey: "smartDetectObject",
          id: cameraId + "." + now.toString(),
        },
        payload: {
          type: smartType,
          smartDetectTypes: [smartType],
          start: now,
          score: 100,
          camera: cameraId,
        },
      });
    }
  }

  /** Open the alertStream long-poll connection.
   *
   *  @returns A reader that yields `HikvisionEventPacket`s until aborted.
   */
  /** Internal helper: open one alertStream connection (used for initial connect
   *  and 401-retry). Returns the (undici-shape) fetch Response — caller is
   *  responsible for validating status and consuming body. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private async openAlertStream(url: string, uri: string, abort: AbortSignal): Promise<any> {

    const headers = await this.authorize("GET", uri);

    headers["Accept"] = "multipart/mixed";

    return fetch(url, {

      method: "GET",
      headers,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      dispatcher: this.streamDispatcher,
      signal: abort,
    } as any);
  }

  public async *eventStream(abort: AbortSignal): AsyncIterable<AlertStreamEvent> {

    const url = `${this.baseUrl}/ISAPI/Event/notification/alertStream`;
    const uri = "/ISAPI/Event/notification/alertStream";

    // Try with cached digest first; on 401, force a fresh challenge and retry.
    let response = await this.openAlertStream(url, uri, abort);

    if(response.status === 401) {

      // Cached digest stale (server tracked nc differently or session expired).
      // Discard cache, force a brand-new challenge round-trip.
      this.digestState = null;
      this.nc = 0;

      response = await this.openAlertStream(url, uri, abort);
    }

    if(response.status !== 200) {

      throw new Error(`alertStream HTTP ${response.status}`);
    }

    const ct = response.headers.get("content-type") ?? "";
    const m = ct.match(/boundary=([^;]+)/);

    if(!m) {

      throw new Error(`alertStream missing boundary in Content-Type: ${ct}`);
    }

    const parser = new AlertStreamParser(m[1].trim().replace(/^"|"$/g, ""));

    if(response.body === null) {

      throw new Error("alertStream null body");
    }

    for await(const chunk of response.body) {

      for(const event of parser.feed(chunk)) {

        yield event;
      }
    }
  }

  /** Internal: send an HTTP request with auto Digest auth.
   *
   *  First call returns 401 with WWW-Authenticate; we cache challenge, build
   *  Authorization header, retry once. Subsequent calls reuse cached challenge with
   *  incremented nc.
   */
  public async request(method: string, uri: string, body?: Buffer | string,
    extraHeaders: Record<string, string> = {}): Promise<Dispatcher.ResponseData> {

    const fullUrl = this.baseUrl + uri;
    const headers = { ...extraHeaders };

    // Add cached Authorization if available.
    const authz = await this.authorize(method, uri);

    Object.assign(headers, authz);

    // First attempt.
    const response = await request(fullUrl, {

      method: method as Dispatcher.HttpMethod,
      headers,
      body,
      dispatcher: this.dispatcher,
    });

    if(response.statusCode !== 401) {

      return response;
    }

    // 401 — get challenge from WWW-Authenticate.
    const wwwAuth = response.headers["www-authenticate"];

    if(!wwwAuth) {

      const errBody = await response.body.text();

      throw new HikvisionAuthError(`401 without WWW-Authenticate; body: ${errBody.slice(0, 200)}`);
    }

    const errText = await response.body.text();

    try {

      this.digestState = parseChallenge(typeof wwwAuth === "string" ? wwwAuth : wwwAuth[0]);
      this.nc = 0;
    } catch(err) {

      throw new HikvisionAuthError(`invalid WWW-Authenticate: ${err instanceof Error ? err.message : err}`);
    }

    // Retry with Digest auth.
    const retryHeaders = { ...extraHeaders, ...await this.authorize(method, uri) };
    const retryResponse = await request(fullUrl, {

      method: method as Dispatcher.HttpMethod,
      headers: retryHeaders,
      body,
      dispatcher: this.dispatcher,
    });

    if(retryResponse.statusCode === 401) {

      const retryBody = await retryResponse.body.text();
      const lockout = extractLockoutSeconds(retryBody) ?? extractLockoutSeconds(errText);

      throw new HikvisionAuthError(
        "Digest auth failed (bad credentials or account locked)",
        lockout,
      );
    }

    return retryResponse;
  }

  /** Build Authorization header for a request, using cached Digest challenge. */
  private async authorize(method: string, uri: string): Promise<Record<string, string>> {

    if(this.digestState === null) {

      return {};
    }

    this.nc++;

    const cnonce = randomBytes(8).toString("hex");
    const authz = buildResponse(

      this.digestState,
      method,
      uri,
      this.user,
      this.password,
      { cnonce, nc: this.nc },
    );

    return { Authorization: authz };
  }
}

// ─── XML parsing helpers ─────────────────────────────────────────────

function getTag(xml: string, tag: string): string | undefined {

  const m = xml.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));

  return m ? m[1].trim() : undefined;
}

function parseDeviceInfo(xml: string, host: string): HikvisionNvrConfig {

  return defaultNvrConfig({

    deviceName: getTag(xml, "deviceName") ?? "",
    deviceID: getTag(xml, "deviceID") ?? "",
    deviceDescription: getTag(xml, "deviceDescription") ?? "",
    deviceLocation: getTag(xml, "deviceLocation") ?? "",
    systemContact: getTag(xml, "systemContact") ?? "",
    model: getTag(xml, "model") ?? "",
    serialNumber: getTag(xml, "serialNumber") ?? "",
    macAddress: getTag(xml, "macAddress") ?? "",
    firmwareVersion: getTag(xml, "firmwareVersion") ?? "",
    firmwareReleasedDate: getTag(xml, "firmwareReleasedDate"),
    encoderVersion: getTag(xml, "encoderVersion") ?? "",
    encoderReleasedDate: getTag(xml, "encoderReleasedDate"),
    bootVersion: getTag(xml, "bootVersion"),
    bootReleasedDate: getTag(xml, "bootReleasedDate"),
    hardwareVersion: getTag(xml, "hardwareVersion"),
    deviceType: getTag(xml, "deviceType") ?? "",
    telecontrolID: getTag(xml, "telecontrolID"),
    videoInputPortNum: parseInt(getTag(xml, "videoInputPortNum") ?? "1", 10),
    host,
  });
}

function parseChannelList(xml: string): HikvisionCameraConfig[] {

  // Each channel is in `<InputProxyChannel>...</InputProxyChannel>`.
  const out: HikvisionCameraConfig[] = [];
  const channelRegex = /<InputProxyChannel>[\s\S]*?<\/InputProxyChannel>/g;
  const channels = xml.match(channelRegex) ?? [];

  for(const block of channels) {

    const id = parseInt(getTag(block, "id") ?? "0", 10);

    if(id === 0) {

      continue;
    }

    const name = getTag(block, "name") ?? `Channel ${id}`;
    const online = (getTag(block, "online") ?? "true").toLowerCase() === "true";
    const ip = getTag(block, "ipAddress");
    const port = parseInt(getTag(block, "managePortNo") ?? "80", 10);
    const srcPort = parseInt(getTag(block, "srcInputPort") ?? "1", 10);

    out.push(defaultCameraConfig({

      id: String(id),
      name,
      online,
      sourceInputPortDescriptor: ip ? { ipAddress: ip, managePortNo: port, srcInputPort: srcPort } : undefined,
    }));
  }

  return out;
}

function extractLockoutSeconds(xmlBody: string): number | undefined {

  const lt = getTag(xmlBody, "lockedTime") ?? getTag(xmlBody, "retryLockTime");

  if(lt === undefined) {

    return undefined;
  }

  const n = parseInt(lt, 10);

  return Number.isFinite(n) ? n : undefined;
}
