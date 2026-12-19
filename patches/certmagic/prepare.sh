#!/bin/sh
# Local copy only. Never patch the shared Go module cache.
set -eu
version=v0.25.6
module=github.com/caddyserver/certmagic
sum='h1:vHMtFSLKTa6kuZz6w0SnRMpQ388tSkww8ye355BgAM4='
go mod download -json "$module@$version" | grep -F "\"Sum\": \"$sum\"" >/dev/null
src="$(go env GOMODCACHE)/$module@$version"
if command -v cygpath >/dev/null; then src=$(cygpath -u "$src"); fi
out=${1:?specify an unused output directory}
mkdir "$out"
cp -R "$src/." "$out/"
chmod u+w "$out"
cp "$(dirname "$0")"/dual_txt*.go "$out/"
# Keep CNAME validation and the upstream authoritative-server path intact.
awk '
/^func checkDNSPropagation\(/ {
    print "// Modified by Caddy UI to check configured recursive resolvers over UDP and TCP."
    print
    print "\tif recType == dns.TypeTXT && !checkAuthoritativeServers {"
    print "\t\treturn checkDualTXT(ctx, fqdn, expectedValue, resolvers)"
    print "\t}"
    n++
    next
}
{ print }
END { if (n != 1) exit 1 }
' "$src/dnsutil.go" > "$out/dnsutil_patched.tmp"
chmod u+w "$out/dnsutil.go"
mv -f "$out/dnsutil_patched.tmp" "$out/dnsutil.go"
