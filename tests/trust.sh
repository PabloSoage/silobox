#!/bin/bash
# Checks that images that need a signature are not taken without it, with a registry of its own in
# a container. The signatures are made here as cosign makes them, in both of its shapes.
# Usage: tests/trust.sh SILOBOX
s=$1 failed=0 port=5057
folder=$(mktemp -d "$HOME/trust.XXXXXX"); here=$folder; command -v cygpath >/dev/null && here=$(cygpath -m "$folder")
at=localhost:$port; url=http://127.0.0.1:$port/v2/tt
clean() { "$s" rm -f -v tt-registry; "$s" trust rm $at/tt; "$s" trust rm $at/tt/deep; "$s" rmi $at/tt:1; "$s" rmi $at/tt:2; rm -rf "$folder"; }
trap 'clean >/dev/null 2>&1' EXIT
check() { # name, what is expected (a pattern), what came
    case $3 in $2) echo "ok   $1" ;; *) echo "FAIL $1: $3"; failed=1 ;; esac
}
cd "$folder" || exit 1
# The one of macOS does not know Ed25519.
if [ -d /opt/homebrew/opt/openssl@3/bin ]; then PATH=/opt/homebrew/opt/openssl@3/bin:$PATH; fi
one=application/vnd.oci.image.manifest.v1+json list=application/vnd.oci.image.index.v1+json
sum() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
encode() { base64 < "$1" | tr -d '\r\n'; }
sign() { # key, file: writes the signature
    if [ "$1" = ed ]; then openssl pkeyutl -sign -rawin -inkey ed.key -in "$2" -out signature
    else openssl dgst -sha256 -sign "$1.key" -out signature "$2"; fi
    encode signature
}
blob() { # file
    local to; to=$(curl -s -i -X POST "$url/blobs/uploads/" | tr -d '\r' | sed -n 's/^[Ll]ocation: *//p'); to=${to/localhost/127.0.0.1}
    case $to in /*) to=http://127.0.0.1:$port$to ;; esac
    curl -s -X PUT -H 'Content-Type: application/octet-stream' --data-binary "@$1" "$to&digest=sha256:$(sum "$1")"
}
manifest() { curl -s -X PUT -H "Content-Type: $2" --data-binary "@$1" "$url/manifests/$3"; } # file, kind, name
part() { echo "{\"mediaType\":\"$2\",\"size\":$(wc -c < "$1" | tr -d ' '),\"digest\":\"sha256:$(sum "$1")\"$3}"; } # file, kind, more
old() { # key, the digest that it says
    printf '{"critical":{"identity":{"docker-reference":"x"},"image":{"docker-manifest-digest":"%s"},"type":"cosign container image signature"},"optional":null}' "$2" > text
    printf '{}' > empty; blob text; blob empty
    mark=",\"annotations\":{\"dev.cosignproject.cosign/signature\":\"$(sign "$1" text)\"}"
    printf '{"schemaVersion":2,"mediaType":"%s","config":%s,"layers":[%s]}' $one "$(part empty application/vnd.oci.image.config.v1+json)" "$(part text application/vnd.dev.cosign.simplesigning.v1+json "$mark")" > signed
    manifest signed $one "sha256-${digest#sha256:}.sig"
}
new() { # key, the digest that it says
    kind=application/vnd.dev.sigstore.bundle.v0.3+json type=application/vnd.in-toto+json
    printf '{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"%s"}}],"predicateType":"https://sigstore.dev/cosign/sign/v1","predicate":{}}' "${2#sha256:}" > text
    { printf 'DSSEv1 %s %s %s ' ${#type} $type "$(wc -c < text | tr -d ' ')"; cat text; } > whole
    printf '{"mediaType":"%s","dsseEnvelope":{"payload":"%s","payloadType":"%s","signatures":[{"sig":"%s"}]}}' $kind "$(encode text)" $type "$(sign "$1" whole)" > bundle
    printf '{}' > empty; blob bundle; blob empty
    printf '{"schemaVersion":2,"mediaType":"%s","artifactType":"%s","config":%s,"layers":[%s]}' $one $kind "$(part empty application/vnd.oci.empty.v1+json)" "$(part bundle $kind)" > signed
    manifest signed $one "sha256:$(sum signed)"
    printf '{"schemaVersion":2,"mediaType":"%s","manifests":[%s]}' $list "$(part signed $one ",\"artifactType\":\"$kind\"")" > all
    manifest all $list "sha256-${digest#sha256:}"
}
take() { "$s" rmi $at/tt:1 >/dev/null 2>&1; "$s" pull $at/tt:1 2>&1 | tail -n 1; }

for k in ec other; do openssl ecparam -name prime256v1 -genkey -noout -out $k.key; done
openssl genpkey -algorithm ed25519 -out ed.key 2>/dev/null && kinds="ed rsa" || kinds=rsa # LibreSSL does not know it.
openssl genrsa -out rsa.key 2048 2>/dev/null
for k in ec other ed rsa; do openssl pkey -in $k.key -pubout -out $k.pub 2>/dev/null; done
"$s" run -d --name tt-registry -p 127.0.0.1:$port:5000 registry:3 >/dev/null 2>&1
for _ in $(seq 50); do curl -s "http://127.0.0.1:$port/v2/" >/dev/null && break; sleep 0.2; done
"$s" pull alpine >/dev/null 2>&1; "$s" tag alpine $at/tt:1; "$s" push $at/tt:1 >/dev/null 2>&1
check 'nobody asks for a signature' "$at/tt:1" "$(take)"
digest=$(curl -s -I -H "Accept: $one, application/vnd.docker.distribution.manifest.v2+json" "$url/manifests/1" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: *//p')

check 'a key that is not one' '*key is not good*' "$("$s" trust add $at/tt --key "$here/ec.key" 2>&1)"
check 'who has to sign' "$at/tt" "$("$s" trust add $at/tt --key "$here/ec.pub" 2>&1)"
check 'the list' "$at/tt  MFkw*" "$("$s" trust ls 2>&1)"
check 'without a signature' '*is not signed*' "$(take)"
check 'nothing is left of it' '*no such image*' "$("$s" tag $at/tt:1 $at/tt:2 2>&1)"
check 'nor to run it' '*is not signed*' "$("$s" run --rm $at/tt:1 true 2>&1)"
check 'nor to build from it' '*is not signed*' "$(printf 'FROM %s/tt:1\nRUN true\n' $at | "$s" build -t tt-built - 2>&1)"
for shape in old new; do
    $shape other "$digest"; check "$shape: of another key" '*is not signed*' "$(take)"
    $shape ec "sha256:$(printf 1%.0s $(seq 64))"; check "$shape: of another image" '*is not signed*' "$(take)"
    $shape ec "$digest"; check "$shape: a good one" "$at/tt:1" "$(take)"
    $shape other "$digest"
done
check 'verify with a key' "$digest" "$("$s" verify --key "$here/other.pub" $at/tt:1 2>&1)"
check 'verify with those that are trusted' '*is not signed*' "$("$s" verify $at/tt:1 2>&1)"
for k in $kinds; do
    old $k "$digest"; new $k "$digest"
    check "a key of $k" "$digest" "$("$s" verify --key "$here/$k.pub" $at/tt:1 2>&1)"
done
"$s" trust add $at/tt --key "$here/rsa.pub" >/dev/null 2>&1
check 'any of two keys' "$at/tt:1" "$(take)"
"$s" trust rm $at/tt >/dev/null 2>&1
check 'nobody any more' '*use --key FILE*' "$("$s" verify $at/tt:1 2>&1)"
exit $failed
