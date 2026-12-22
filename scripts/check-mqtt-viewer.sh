#!/bin/sh
set -eu
check_id=$1
key=$(cut -d: -f2 /run/viewer.psk)
set -- -h mqtt-viewer-broker -p 8883 --psk-identity enterprise-viewer --psk "$key" -V mqttv5 -t ot/lab/telemetry/historian
sample=$(mosquitto_sub "$@" -C 1 -W 30 -R)
printf 'Received live telemetry: %.180s\n' "$sample"
result=$(mosquitto_pub "$@" -i "$check_id" -q 1 -m 'viewer-acl-check' -d 2>&1) || true
printf '%s\n' "$result" | grep -Ei 'RC:135|Not authorized'
