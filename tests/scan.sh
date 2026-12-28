#!/bin/bash
# Checks that `scan` finds what an image has, and flaws that are known. Usage: tests/scan.sh SILOBOX
s=$1 failed=0
check() { # name, wanted, got
    # shellcheck disable=SC2053
    if [[ $3 == $2 ]]; then echo "ok   $1"; else echo "FAIL $1: wanted [$2], got [${3:0:600}]"; failed=1; fi
}
folder=$(mktemp -d "$HOME/scan.XXXXXX"); trap 'rm -rf "$folder"; "$s" rmi scan-me >/dev/null 2>&1' EXIT
# An image with old things, that will always have the same flaws.
mkdir -p "$folder/node_modules/lodash" "$folder/site-packages/Jinja2-2.10.dist-info"
echo '{"name":"lodash","version":"4.17.4"}' > "$folder/node_modules/lodash/package.json"
printf 'Metadata-Version: 2.1\nName: Jinja2\nVersion: 2.10\n\nText\n' > "$folder/site-packages/Jinja2-2.10.dist-info/METADATA"
printf 'ID=debian\nVERSION_ID="12"\n' > "$folder/os-release"
printf 'Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.9-1\n' > "$folder/status"
printf 'FROM scratch\nCOPY node_modules /app/node_modules\nCOPY site-packages /usr/lib/python3/site-packages\nCOPY os-release /etc/\nCOPY status /var/lib/dpkg/\n' > "$folder/Dockerfile"
command -v cygpath >/dev/null && place=$(cygpath -m "$folder") || place=$folder
"$s" build -q -t scan-me "$place" >/dev/null 2>&1
check "what there is" "*Jinja2 *PyPI*lodash *npm*openssl *Debian:12*" "$("$s" scan --packages scan-me | sed 's/^jinja2 /Jinja2 /' | sort | tr '\n' ' ')"
out=$("$s" scan scan-me 2>&1)
check "of Debian" "*openssl*CVE-2023-5363*3.0.11-1~deb12u2*" "$(grep CVE-2023-5363 <<< "$out")"
check "of npm" "*lodash*CVE-2019-10744*4.17.12*" "$(grep CVE-2019-10744 <<< "$out")"
check "of Python" "*jinja2*CVE-2019-10906*2.10.1*" "$(grep CVE-2019-10906 <<< "$out")"
"$s" scan --fail-on critical scan-me >/dev/null 2>&1
check "it can stop a script" 1 $?
check "as JSON" "*\"severity\": \"critical\"*" "$("$s" scan --json --severity critical scan-me 2>/dev/null)"
exit $failed
