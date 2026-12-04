#!/bin/bash
# Runs one `marsadix ct-monitor <domain>` process per domain in CT_DOMAINS
# (comma or space separated). If any of them exits (e.g. CertStream unreachable
# after 5 reconnects), the container exits too, so Docker's restart policy
# brings everything back up.
set -u

if [ -z "${CT_DOMAINS:-}" ]; then
  echo "error: CT_DOMAINS is empty. Example: CT_DOMAINS=example.com,example.org" >&2
  exit 2
fi

pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
}
trap 'cleanup; exit 143' TERM INT

for d in $(echo "$CT_DOMAINS" | tr ',' ' '); do
  echo "[entrypoint] starting CT monitor for: $d (source: ${CERTSTREAM_URL:-ws://localhost:8080/})"
  marsadix --no-banner ct-monitor "$d" &
  pids+=($!)
done

wait -n
code=$?
echo "[entrypoint] a CT monitor process exited (code $code); stopping the rest" >&2
cleanup
# a monitor should never exit on its own: report failure so Docker restarts the container
[ "$code" -eq 0 ] && code=1
exit "$code"
