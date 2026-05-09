# homebridge-hikvision-yzj

> ⚠️ **Pre-alpha. v1.0 work in progress (W1/W5).** Forked from [homebridge-unifi-protect](https://github.com/hjdhjd/homebridge-unifi-protect) v7.29.0. Protocol layer is being replaced (UniFi Protect API → Hikvision ISAPI). Not yet usable.

Homebridge plugin for **Hikvision IP cameras and NVRs** via local LAN (ISAPI + RTSP),
providing complete HomeKit integration:

- Live View (H.264 SRTP, hardware-accelerated transcoding)
- HomeKit Secure Video (HKSV) recording
- Motion sensor (ISAPI alertStream)
- Snapshot (RTSP keyframe / ISAPI fallback)
- Camera Status LED toggle
- Night vision (IR-cut + ColorVu white supplement light)
- Two-way audio (capability-gated, ISAPI G.711 µ-law)
- AcuSense person/vehicle classification (when supported)
- Multi-camera support (single IPC or NVR-attached cameras)
- SADP UDP multicast auto-discovery
- Web UI configuration panel

## Acknowledgments

This plugin is a **fork of [homebridge-unifi-protect](https://github.com/hjdhjd/homebridge-unifi-protect)** by HJD.
The architecture, HKSV pacing strategy, snapshot priority chain, FeatureOptions engine, and Web UI scaffolding
all come from that excellent project (ISC licensed).

We replace the UniFi Protect protocol layer with Hikvision ISAPI:

| Layer | UniFi Protect | This plugin |
|---|---|---|
| Authentication | UniFi cookie + CSRF | ISAPI HTTP Digest |
| Camera enumeration | UniFi REST `/proxy/protect/api/cameras` | ISAPI `/System/deviceInfo` + `/ContentMgmt/InputProxy/channels` |
| Realtime events | UniFi WebSocket | ISAPI `/Event/notification/alertStream` long-poll multipart/mixed |
| Live stream source | UniFi livestream WebSocket fmp4 | RTSP `rtsp://user:pass@host:554/Streaming/Channels/{ch}01` |
| Snapshot | UniFi keyframe + REST | RTSP keyframe + ISAPI `/Streaming/channels/{ch}/picture` |
| Two-way audio | UniFi WebSocket talkback | ISAPI `/System/TwoWayAudio/channels/{ch}/audioData` chunked PUT |
| Discovery | User provides controller IP | SADP UDP 37020 multicast |

## Status

- [x] M1 W1: Fork base + rename `protect-*` → `hikvision-*` + delete UniFi-only device classes
- [ ] M2 W2: ISAPI client + alertStream parser + 3 unit tests green
- [ ] M3 W3: Live View on real Hikvision camera + Motion Sensor in iOS Home App
- [ ] M4 W4: HKSV recording + 4000ms pacing + two-way audio capability-gated
- [ ] M5 W5: Web UI (SADP discovery RPC) + npm publish v1.0

See `~/yzj-host/docs/superpowers/specs/2026-05-09-homebridge-hikvision-yzj-design.md` for full design.

## License

Dual-licensed:
- Original work © HJD, ISC license
- Modifications © yzj/allhkpro, MIT license

See [LICENSE.md](./LICENSE.md).
