# Company remote-view demonstration

Deployed and checked on 2 December 2026.

## Open the deployed application

Open `https://localhost:8443/` and sign in with the viewer username and password
configured in `.env`. Existing administrator credentials also work, but provide
no process controls. Keep this page open during the demonstration so it generates
the enterprise API receipts shown in BridgeWatch at `https://localhost:8092/`.

Northstar Water is fictional presentation branding. The page runs in the existing
local gateway container and consumes real simulated lab telemetry. It does not
generate replacement readings when the lab stops and it is not publicly hosted.

## What the audience sees

- Tank T-01's reported measurement, including abnormal values such as 125%.
  Only the decorative tank fill is clamped; the numeric reading is preserved.
- Freshness based on monotonic time since gateway receipt, not the source's
  potentially replayed timestamp. After 15 seconds without a receipt, data is stale.
- Most recent 20 gateway receipts in a trend and eight rows in the delivery log.
  The trend uses receipt order; horizontal spacing does not measure network latency.
- Gateway message count since its process started, forwarded sequence, receipt
  time, role and a trace identifier usable in the IDS presentation.
- Explicit unavailable, session-expired and connection-lost states.
- The logical DNP3 -> MQTT -> gateway -> company-view route, with no claim that
  application receipts are packet captures or that out-of-range values certify an attack.

## Implementation and deployment

`src/company_dashboard.html` is served by `src/it_ot_gateway.py`. The existing
Revocable session cookie, role checks, rate limits and nonce-based browser policy remain in use.
No new dependencies or public-facing ports were added. Docker binds the existing
host port to loopback. The gateway's MQTT subscriber still forwards only the
`dnp3-outstation` stream.

Rebuild/redeploy the full demonstration with `scripts/start-demo.ps1 -Build`.
If recreating just the gateway, recreate its namespace-sharing observers afterward:

```powershell
docker compose --profile live --profile dnp3-live --profile nids --profile evidence up -d --build --no-deps it-ot-gateway
docker compose --profile live --profile dnp3-live --profile nids --profile evidence up -d --no-deps --force-recreate suricata-dmz-live capture-dmz
```

Preserve required capture files before restarting capture services. Before this
deployment, existing DMZ capture files were copied into
`output/review/pre-company-deployment`.

## Verified evidence

- All 14 local regression checks passed, including authenticated read-only
  access, preserving a 125% reading, stale telemetry and excluding the direct
  simulator stream from company telemetry.
- Live browser checks verified login, fresh DNP3-derived telemetry, reload,
  desktop/mobile rendering, the absent command endpoint, logout, and no JavaScript
  exceptions. See `output/review/company-deployment-check.json`.
- A bounded MQTT false-data injection displayed 125% in the company view and
  generated the expected OT-RANGE-001. It recovered to 100% when injection stopped.
  See `output/review/company-attack-check.json` and
  `reports/live-runs/company-fdi-1796193942983.json`.
- Actual live screenshots: `output/review/company-live-desktop.png`,
  `company-live-mobile.png`, and `company-live-fdi.png` in the same folder.
- DMZ Suricata now uses explicit libpcap `any`, resolving its AF_PACKET interface
  failure. Engine startup and zero restarts were observed. Interface-ioctl warnings
  remain in logs; high-volume rule detection and packet-loss behavior are unverified.

## Remaining completion work

1. Deliberate higher-zone MQTT/enterprise network placement and permitted-path tests.
2. General sensor/capture health checks, startup readiness and archived capture links.
3. Repeated independent benign, replay, flood, FDI and DNP3 scenario evaluation,
   including false alerts, detection delay and recovery measurements.
4. Fresh end-to-end Wazuh indexing proof and final presentation evidence.
5. Live telemetry/packet ML evaluation if retained in the approved project scope;
   offline dataset RF scores remain separate from live detection.
