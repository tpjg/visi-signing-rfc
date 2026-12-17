#!/bin/sh
# Validates a message from the web app with DSS, without network: ./check.sh <message.xml> [date, such as 2045-06-01T00:00:00Z]
# DSS gets only the message and the trusted certificates of the app.
set -e
[ -f "$1" ] || { echo "Usage: $0 <message.xml> [date]"; exit 1; }
message=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")"
case=../data/cases/manual
rm -rf "$case" && mkdir -p "$case/trusted"
cp "$message" "$case/message.xml"
cp ../data/app/trust/main/vendors/vendor-a/root-1.cer "$case/trusted/vendor-a.cer"
cp ../data/app/trust/main/vendors/vendor-b/root-1.cer "$case/trusted/vendor-b.cer"
jq -r '.[] | .Name + "\t" + .Certificate' ../data/app/trust/main/timestamp-issuers.json | while IFS="$(printf '\t')" read -r name certificate; do
    echo "$certificate" | base64 -d > "$case/trusted/$name.cer"
done
docker image inspect dss-check > /dev/null 2>&1 || docker build -t dss-check .
docker run --rm --network none -v "$(cd "$case" && pwd):/case:ro" dss-check /case "${2:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
