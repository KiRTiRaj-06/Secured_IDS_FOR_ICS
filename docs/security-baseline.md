# Security baseline

The Compose demo is a software-only training lab. The web ports publish on
loopback and Docker keeps the OT, field and enterprise networks internal. The
DNP3 relay accepts connections from the configured polling gateway on a
dedicated link. The passive IDS records observations.

Mosquitto only listens on TLS port 8883. The startup initializer assigns
a certificate and private key to each service in its own Docker volume. The
broker derives each MQTT identity from its certificate and applies
`config/mqtt/internal.acl`. The operator HMI is the only command publisher.
The enterprise gateway subscribes only to the historian stream. The optional
MQTT viewer bridge imports that stream over mutual TLS. Its viewer-facing
listener retains its separate PSK and read-only ACL.

For the web demo, trust the public Caddy lab CA exported by
`scripts/start-demo.ps1`. The HMI, IDS console and enterprise viewer use
revocable, HTTP-only session cookies over HTTPS. A viewer can access
telemetry, an operator can change the simulated tank, and an IDS administrator
can collect a baseline or a packet window.

The local alert store is the live writer of `output/alerts.jsonl`. It keeps
the current file and one prior segment. Suricata retains the latest 32
minute-stamped EVE segments per live sensor, and tcpdump rotates four captures
per monitoring point. Previously saved raw logs stay in their original directories.
The IDS console and Wazuh reader continue to consume evidence through their
existing configuration and paths.

Use `model-trainer` for offline model jobs. Only load artifacts from a
trusted source. To enable a model in the live detector, place the approved
`random-forest.joblib` in `models` and set `MODEL_SHA256` to its approved
SHA-256. The live detector mounts models read-only and otherwise continues
with rule-based detection.

Local credentials, model artifacts and captures stay outside the Docker
build contexts.
