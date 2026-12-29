#!/bin/bash
# Who has signed the images of Apptainer: sif-signed.sh SILOBOX [APPTAINER]. Without the last one, they are signed in
# the same way by sif-sign.py.
s=$1 a=$2 good=0 bad=0; here=$(dirname "$0")
export MSYS_NO_PATHCONV=1
folder=$(mktemp -d); at=$folder
command -v cygpath >/dev/null && at=$(cygpath -m "$folder")
export GNUPGHOME=$folder/keys; mkdir "$GNUPGHOME"; chmod 700 "$GNUPGHOME" 2>/dev/null
trap 'gpgconf --kill all 2>/dev/null; $s trust rm .sif >/dev/null 2>&1; rm -rf "$folder"' EXIT
check() {
    if [[ $3 == $2 ]]; then good=$((good + 1)); echo "ok   $1"; else bad=$((bad + 1)); echo "BAD  $1: wanted <$2>, got <$3>"; fi
}
if $s trust ls | grep -q '^\.sif '; then echo 'there are rules for .sif files: not to be changed'; exit 1; fi
python=$(command -v python3 || command -v python); $python -c '' 2>/dev/null || python=python
$s pull -q alpine >/dev/null 2>&1; $s save -o "$at/plain.sif" alpine
key() { gpg --batch --quiet --passphrase '' --quick-generate-key "$1 <$1@example.org>" "$2" sign "$3" 2>/dev/null; gpg --armor --export "$1@example.org" > "$folder/$1.asc"; }
key rsa rsa3072 0; key ed ed25519 0; key nist nistp256 0; key late rsa2048 0
openssl ecparam -name prime256v1 -genkey -noout -out "$at/ec.pem" 2>/dev/null; openssl ec -in "$at/ec.pem" -pubout -out "$at/ec.pub" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$at/other.pem" 2>/dev/null; openssl ec -in "$at/other.pem" -pubout -out "$at/other.pub" 2>/dev/null
for k in rsa ed nist gone; do
    [ $k = gone ] && key gone rsa2048 seconds=6
    cp "$folder/plain.sif" "$folder/$k.sif"; $python "$here/sif-sign.py" "$at/$k.sif" pgp "$k@example.org"
done
check 'a key that is still good' "$at/gone.sif" "$($s verify --key "$at/gone.asc" "$at/gone.sif" 2>&1)"
cp "$folder/plain.sif" "$folder/ec.sif"; $python "$here/sif-sign.py" "$at/ec.sif" dsse "$at/ec.pem"
sleep 7
tell() { $s verify --key "$at/$1" "$at/$2" 2>&1; }
for k in rsa ed nist; do check "OpenPGP, $k" "$at/$k.sif" "$(tell $k.asc $k.sif)"; done
check 'a key that is over' '*nobody trusted*' "$(tell gone.asc gone.sif)"
check 'PEM' "$at/ec.sif" "$(tell ec.pub ec.sif)"
check 'another key' '*nobody trusted has signed it*' "$(tell other.pub ec.sif)"
check 'another one of OpenPGP' '*nobody trusted has signed it*' "$(tell late.asc rsa.sif)"
check 'without a signature' '*not signed*' "$(tell ec.pub plain.sif)"
# One byte of its files, of what is told of them, of the head, and of the text that was signed.
place=$($python - "$at/ec.sif" 2>/dev/null <<'P'
import struct, sys
d = open(sys.argv[1], 'rb').read()
at = [4096 * 0 + struct.unpack_from('<q', d, 96)[0] + 585 * i for i in range(48)]
main = next(p for p in at if d[p + 4] and struct.unpack_from('<i', d, p)[0] == 0x4004)
print(struct.unpack_from('<q', d, main + 17)[0] + 5000, main + 75, 50)
P
)
for n in $place; do
    cp "$folder/ec.sif" "$folder/bad.sif"; printf '\377' | dd of="$folder/bad.sif" bs=1 seek="$n" conv=notrunc 2>/dev/null
    check "changed at $n" '*not as it was*' "$(tell ec.pub bad.sif)"
done
for k in rsa ec; do
    sed 's/"version": 1/"version": 2/; s/eyJ2/eyJ3/' "$folder/$k.sif" > "$folder/bad.sif"
    check "its signature changed, $k" '*nobody trusted*' "$(tell $( [ $k = ec ] && echo ec.pub || echo $k.asc) bad.sif)"
done
run() { $s run --rm "$at/$1" echo it runs 2>&1 | tail -n 1; }
check 'before anybody is trusted' 'it runs' "$(run plain.sif)"
$s trust add .sif --key "$at/rsa.asc" >/dev/null; $s trust add .sif --key "$at/ec.pub" >/dev/null
check 'one that is signed runs' 'it runs' "$(run rsa.sif)"
check 'and with the other key' 'it runs' "$(run ec.sif)"
check 'one that is not does not, though it did before' '*not signed*' "$(run plain.sif)"
check 'nor of somebody else' '*nobody trusted*' "$(run ed.sif)"
check 'nor is it loaded' '*not signed*' "$($s load -i "$at/plain.sif" 2>&1)"
check 'not for a registry' '*only for the files*' "$($s trust add alpine --key "$at/rsa.asc" 2>&1)"
if [ -n "$a" ]; then
    cp "$folder/plain.sif" "$folder/theirs.sif"; $a sign --key "$at/ec.pem" "$at/theirs.sif" >/dev/null 2>&1
    check 'signed by Apptainer' "$at/theirs.sif" "$(tell ec.pub theirs.sif)"
    check 'which believes these too' '*' "$($a verify --key "$at/ec.pub" "$at/ec.sif" >/dev/null 2>&1 && echo yes || echo BAD)"
    export APPTAINER_CONFIGDIR=$folder/config
    $a key newpair -N Who -E who@example.org -C x -P '' -U=false >/dev/null 2>&1
    $a key export --armor "$folder/who.asc" >/dev/null 2>&1 <<< 0
    cp "$folder/plain.sif" "$folder/theirs.sif"; $a sign "$folder/theirs.sif" >/dev/null 2>&1 <<< 0
    check 'signed by Apptainer with OpenPGP' "$at/theirs.sif" "$(tell who.asc theirs.sif)"
    $s trust rm .sif >/dev/null
    # Encrypted by root, with LUKS, and by anybody else, with gocryptfs; with a password and with a key.
    openssl genrsa -traditional -out "$at/rsa.pem" 3072 2>/dev/null; openssl rsa -in "$at/rsa.pem" -RSAPublicKey_out -out "$at/rsa.pub" 2>/dev/null
    for who in '' sudo; do
        rm -f "$folder"/e-*.sif
        $who env APPTAINER_ENCRYPTION_PASSPHRASE='a pass' $a build --encrypt "$at/e-pass.sif" "$at/plain.sif" >"$folder/log" 2>&1 || tail -n 3 "$folder/log"
        $who $a build --pem-path="$at/rsa.pub" "$at/e-key.sif" "$at/plain.sif" >"$folder/log" 2>&1 || tail -n 3 "$folder/log"
        check "encrypted with a password, by ${who:-anybody}" 'it runs' "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pass' run e-pass.sif)"
        check "with a key" 'it runs' "$(APPTAINER_ENCRYPTION_PEM_PATH=$at/rsa.pem run e-key.sif)"
        $s rmi -f $($s images | awk '$1 ~ /sif.e-/ {print $1":"$2}') >/dev/null 2>&1
        check 'with another password' '*not encrypted with that key*' "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pas' run e-pass.sif)"
        check 'without one' '*set APPTAINER_ENCRYPTION_PASSPHRASE*' "$(run e-pass.sif)"
        check 'nor with a key' '*set APPTAINER_ENCRYPTION_PEM_PATH*' "$(run e-key.sif)"
    done
fi
echo "$good good, $bad bad"; [ $bad = 0 ]
