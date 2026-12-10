# Suricata Rules

`local.rules` is a small project-owned rule set for laboratory visibility. It must be loaded through a Suricata configuration that includes this directory. Use signature IDs in the private `9000000` range only within this project and change them if they conflict with a lab deployment.

The live MQTT, DNP3 and gateway sensors use the ET Open snapshot installed by `suricata-update` when the image is built. The sensors load their local rules with `-s` alongside the feed. Matches include the upstream signature name and ID in EVE and the unified alert log. The sensors operate passively.

To refresh the snapshot, run these commands from the project root. Building downloads and tests the rules before the running sensors are replaced.

```powershell
docker build --no-cache -t ics-ids-suricata:et-open config/suricata
docker compose --profile '*' up -d --no-deps suricata-live suricata-dnp3-live suricata-dmz-live
```

Suricata handles signature detection and EVE JSON logging. DNP3 command authorization remains the Zeek/ICSNPP plus policy-normalization responsibility because it requires the command source and operation context.
