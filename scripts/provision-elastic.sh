#!/usr/bin/env bash
# Provision Elasticsearch 9.x as a single-node lab SIEM inside the soc-siem guest.
#
# Run inside the guest with internet (NAT), then switch the NIC back to host-only:
#   scp scripts/provision-elastic.sh soclab@soc-siem:/tmp/
#   ssh soclab@soc-siem 'sudo bash /tmp/provision-elastic.sh'
#
# Choices worth knowing:
#   * single-node discovery — no clustering, no master election, no bootstrap checks
#   * heap 3 GB on an 8 GB guest: ~4.5 GB resident for ES, leaving room for the OS
#   * ML and the GeoIP downloader are off. ML is RAM-hungry and GeoIP tries to fetch a
#     database at boot, which will log errors forever once the guest is back on host-only.
#   * security stays ON, with the package's self-signed TLS. The CA cert is copied to
#     /root/http_ca.crt so the host can trust it instead of disabling verification.

set -euo pipefail

ES_MAJOR=9
HEAP_GB=3
CA_OUT=/root/http_ca.crt
CRED_OUT=/root/elastic-credentials.txt

log() { printf '\n== %s\n' "$*"; }

log "adding the Elastic apt repository"
install -d -m 0755 /usr/share/keyrings
curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch \
  | gpg --batch --yes --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/${ES_MAJOR}.x/apt stable main" \
  > /etc/apt/sources.list.d/elastic-${ES_MAJOR}.x.list

log "installing elasticsearch"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq elasticsearch >/dev/null

ES_YML=/etc/elasticsearch/elasticsearch.yml

log "configuring $ES_YML"
# Append rather than overwrite: the package's own block holds the TLS/keystore settings and
# replacing the file would silently disable security.
append_if_absent() {
  local key="$1" value="$2"
  if ! grep -qE "^[[:space:]]*${key}:" "$ES_YML"; then
    printf '%s: %s\n' "$key" "$value" >> "$ES_YML"
    echo "  + $key: $value"
  else
    echo "  = $key already set, left alone"
  fi
}

append_if_absent "cluster.name"                     "soc-lab"
append_if_absent "node.name"                        "soc-siem"
append_if_absent "discovery.type"                   "single-node"
append_if_absent "network.host"                     "0.0.0.0"
append_if_absent "http.port"                        "9200"
append_if_absent "xpack.ml.enabled"                 "false"
append_if_absent "ingest.geoip.downloader.enabled"  "false"

# The package ships `cluster.initial_master_nodes`, and Elasticsearch refuses to boot with
# both that and `discovery.type: single-node`:
#   "setting [cluster.initial_master_nodes] is not allowed when [discovery.type] is set to
#    [single-node]"
# Comment it out rather than deleting it, so the original intent stays visible.
if grep -qE "^[[:space:]]*discovery\.type:[[:space:]]*single-node" "$ES_YML"; then
  if grep -qE "^[[:space:]]*cluster\.initial_master_nodes:" "$ES_YML"; then
    sed -i -E 's/^([[:space:]]*)(cluster\.initial_master_nodes:)/\1# \2/' "$ES_YML"
    echo "  ~ commented out cluster.initial_master_nodes (incompatible with single-node)"
  fi
fi

log "setting heap to ${HEAP_GB}g"
install -d -m 0755 /etc/elasticsearch/jvm.options.d
cat > /etc/elasticsearch/jvm.options.d/heap.options <<EOF
-Xms${HEAP_GB}g
-Xmx${HEAP_GB}g
EOF

log "starting elasticsearch"
systemctl daemon-reload
systemctl enable --now elasticsearch

log "waiting for the API (up to 180 s)"
for _ in $(seq 1 60); do
  # The cluster refuses unauthenticated calls, so a 401 also means it is up.
  code=$(curl -s -k -o /dev/null -w '%{http_code}' https://localhost:9200 2>/dev/null || true)
  if [ "$code" = "401" ] || [ "$code" = "200" ]; then
    echo "  API responding ($code)"
    break
  fi
  if ! systemctl is-active --quiet elasticsearch; then
    echo "  service is not active; last log lines:" >&2
    grep -iE "error|exception|fatal|Caused by" /var/log/elasticsearch/*.log 2>/dev/null | tail -5 >&2
    exit 1
  fi
  sleep 3
done

log "resetting the elastic password"
PASSWORD=$(/usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic -b -s | awk '{print $NF}')
{
  echo "url:      https://127.0.0.1:9200"
  echo "user:     elastic"
  echo "password: ${PASSWORD}"
  echo "ca_cert:  ${CA_OUT}"
  echo
  echo "lab VM only. The harness reads this; nothing here is exposed."
} > "$CRED_OUT"
chmod 600 "$CRED_OUT"

log "copying the CA certificate"
# /root, not /tmp: /tmp is cleared on reboot and the credentials would vanish.
cp /etc/elasticsearch/certs/http_ca.crt "$CA_OUT"
chmod 644 "$CA_OUT"

log "cluster health"
curl -s -k -u "elastic:${PASSWORD}" https://localhost:9200/_cluster/health?pretty

log "done"
echo "credentials: $CRED_OUT"
echo "ca cert:     $CA_OUT"
