#!/bin/bash
# Checks that `scan` finds what an image has, and flaws that are known. Usage: tests/scan.sh SILOBOX
s=$1 failed=0
check() { # name, wanted, got
    # shellcheck disable=SC2053
    if [[ $3 == $2 ]]; then echo "ok   $1"; else echo "FAIL $1: wanted [$2], got [${3:0:600}]"; failed=1; fi
}
folder=$(mktemp -d "$HOME/scan.XXXXXX"); trap 'rm -rf "$folder"; "$s" rmi scan-me scan-java >/dev/null 2>&1' EXIT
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
mkdir "$folder/java"
printf 'FROM alpine\nADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar /app/\nRUN apk add -q ripgrep\n' > "$folder/java/Dockerfile"
# It brings two things of others: if it cannot, that is what has to be seen.
"$s" build -q -t scan-java "$place/java" > "$folder/built" 2>&1 || tail -5 "$folder/built"
check "of Java" "critical*log4j-core*2.14.1*CVE-2021-44228*" "$("$s" scan scan-java 2>/dev/null | grep CVE-2021-44228)"
check "programs of Rust" "*aho-corasick*crates.io*" "$("$s" scan --packages scan-java | grep '^aho-corasick ')"
# What RPM left there before it used SQLite, next to what RPM itself says.
for old in rockylinux:8 opensuse/leap:15.6; do
    "$s" run --rm "$old" rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null | tr -d '\r' | grep -v gpg-pubkey | sort -u > "$folder/wanted"
    "$s" scan --packages "$old" 2>/dev/null | grep -E "Rocky|openSUSE" | grep -v gpg-pubkey | awk '{print $1, $2}' | sed 's/ [0-9]*:/ /' | sort -u > "$folder/got"
    test "$(wc -l < "$folder/wanted")" -gt 100 && cmp "$folder/wanted" "$folder/got"
    check "the packages of $old" 0 $?
done
check "of Red Hat" "*CVE-2024-3596*el8*" "$("$s" run --rm registry.access.redhat.com/ubi8/ubi-minimal:8.6 true 2>/dev/null; "$s" scan registry.access.redhat.com/ubi8/ubi-minimal:8.6 2>/dev/null | grep krb5-libs)"
exit $failed
