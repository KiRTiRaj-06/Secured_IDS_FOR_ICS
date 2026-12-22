FROM jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3

# Install the ET Open snapshot during build so passive sensors start offline.
RUN suricata-update --no-reload \
    && grep -q 'msg:"ET MALWARE ' /var/lib/suricata/rules/suricata.rules

# The base image declares a data volume that can survive container replacement.
# Keep the active snapshot in the image so every deployment uses the built feed.
RUN mkdir -p /opt/et-open \
    && cp /var/lib/suricata/rules/suricata.rules /opt/et-open/ \
    && sed -i 's|^default-rule-path:.*|default-rule-path: /opt/et-open|' /etc/suricata/suricata.yaml
