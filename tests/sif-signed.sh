#!/bin/bash
# Images of Apptainer that are signed or encrypted, read and made: sif-signed.sh SILOBOX [APPTAINER]. Without the last one, they are signed in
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
# Signed by silobox, with each kind of key, and twice.
openssl genpkey -algorithm ed25519 -out "$at/ed.pem" 2>/dev/null; openssl pkey -in "$at/ed.pem" -pubout -out "$at/ed.pub" 2>/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$at/long.pem" 2>/dev/null; openssl pkey -in "$at/long.pem" -pubout -out "$at/long.pub" 2>/dev/null
cp "$folder/plain.sif" "$folder/own.sif"
check 'nothing is signed without a private key' '*does not have a private key*' "$($s sign --key "$at/ec.pub" "$at/own.sif" 2>&1)"
for k in ec ed long; do
    check "signed here, $k" "$at/own.sif" "$($s sign --key "$at/$k.pem" "$at/own.sif" 2>&1)"
    check "and good, $k" "$at/own.sif" "$(tell $k.pub own.sif)"
done
check 'the first one still is' "$at/own.sif" "$(tell ec.pub own.sif)"
check 'not that of another key' '*nobody trusted*' "$(tell other.pub own.sif)"
check 'and it runs' 'it runs' "$(run own.sif)"
# Encrypted by silobox.
openssl genrsa -traditional -out "$at/rsa.pem" 3072 2>/dev/null || openssl genrsa -out "$at/rsa.pem" 3072 2>/dev/null
openssl rsa -in "$at/rsa.pem" -RSAPublicKey_out -out "$at/rsa.pub" 2>/dev/null
forget() { $s rmi -f $($s images | awk '$1 ~ /sif.[eo]-/ {print $1":"$2}') >/dev/null 2>&1; }
printf 'FROM alpine\nENV WHO="somebody unusual"\nRUN echo a secret file > /note\nCMD ["sh", "-c", "echo $WHO, $(cat /note)"]\n' | $s build -q -t sif-secret - >/dev/null
check 'not encrypted without a key' '*set APPTAINER_ENCRYPTION_PASSPHRASE*' "$($s save --encrypt -o "$at/o-pass.sif" sif-secret 2>&1)"
APPTAINER_ENCRYPTION_PASSPHRASE='a pass' $s save --encrypt -o "$at/o-pass.sif" sif-secret
APPTAINER_ENCRYPTION_PEM_PATH=$at/rsa.pub $s save --encrypt -o "$at/o-key.sif" sif-secret
check 'nothing of it can be read' 0 "$(cat "$folder"/o-*.sif | grep -a -c 'unusual\|secret file')"
check 'nor is anything left' '' "$(ls -A "$folder" | grep 'partial\|plain$')"
check 'encrypted here with a password' '*somebody unusual, a secret file' "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pass' $s run --rm "$at/o-pass.sif" 2>&1)"
check 'and with a key' '*somebody unusual, a secret file' "$(APPTAINER_ENCRYPTION_PEM_PATH=$at/rsa.pem $s run --rm "$at/o-key.sif" 2>&1)"
check 'not with another password' '*not encrypted with that key*' "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pas' run o-pass.sif)"
check 'nor with none' '*set APPTAINER_ENCRYPTION_PEM_PATH*' "$(run o-key.sif)"
check 'signed too' "$at/o-key.sif" "$($s sign --key "$at/ec.pem" "$at/o-key.sif" 2>&1)"
check 'and good without its key' "$at/o-key.sif" "$(tell ec.pub o-key.sif)"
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
    check 'which believes these too' yes "$($a verify --key "$at/ec.pub" "$at/ec.sif" >/dev/null 2>&1 && echo yes)"
    # It wants all the signatures of a file to be of the key that it is given.
    for k in ec ed long; do
        cp "$folder/plain.sif" "$folder/one-$k.sif"; $s sign --key "$at/$k.pem" "$at/one-$k.sif" >/dev/null 2>&1
        check "and those signed by silobox, $k" yes "$($a verify --key "$at/$k.pub" "$at/one-$k.sif" >/dev/null 2>&1 && echo yes)"
    done
    check 'but not of another key' no "$($a verify --key "$at/other.pub" "$at/one-ec.sif" >/dev/null 2>&1 || echo no)"
    export APPTAINER_CONFIGDIR=$folder/config
    $a key newpair -N Who -E who@example.org -C x -P '' -U=false >/dev/null 2>&1
    $a key export --armor "$folder/who.asc" >/dev/null 2>&1 <<< 0
    cp "$folder/plain.sif" "$folder/theirs.sif"; $a sign "$folder/theirs.sif" >/dev/null 2>&1 <<< 0
    check 'signed by Apptainer with OpenPGP' "$at/theirs.sif" "$(tell who.asc theirs.sif)"
    $s trust rm .sif >/dev/null
    check 'encrypted by silobox, with a password' 'somebody unusual, a secret file' "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pass' $a run "$at/o-pass.sif" 2>&1 | tail -n 1)"
    check 'and with a key' 'somebody unusual, a secret file' "$($a run --pem-path="$at/rsa.pem" "$at/o-key.sif" 2>&1 | tail -n 1)"
    check 'which Apptainer does not run with another password' no "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pas' $a run "$at/o-pass.sif" >/dev/null 2>&1 || echo no)"
    # Encrypted by root, with LUKS, and by anybody else, with gocryptfs; with a password and with a key.
    for who in '' sudo; do
        rm -f "$folder"/e-*.sif
        $who env APPTAINER_ENCRYPTION_PASSPHRASE='a pass' $a build --encrypt "$at/e-pass.sif" "$at/plain.sif" >"$folder/log" 2>&1 || tail -n 3 "$folder/log"
        $who $a build --pem-path="$at/rsa.pub" "$at/e-key.sif" "$at/plain.sif" >"$folder/log" 2>&1 || tail -n 3 "$folder/log"
        check "encrypted with a password, by ${who:-anybody}" 'it runs' "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pass' run e-pass.sif)"
        check "with a key" 'it runs' "$(APPTAINER_ENCRYPTION_PEM_PATH=$at/rsa.pem run e-key.sif)"
        forget
        check 'with another password' '*not encrypted with that key*' "$(APPTAINER_ENCRYPTION_PASSPHRASE='a pas' run e-pass.sif)"
        check 'without one' '*set APPTAINER_ENCRYPTION_PASSPHRASE*' "$(run e-pass.sif)"
        check 'nor with a key' '*set APPTAINER_ENCRYPTION_PEM_PATH*' "$(run e-key.sif)"
    done
fi
forget; $s rmi -f sif-secret >/dev/null 2>&1
echo "$good good, $bad bad"; [ $bad = 0 ]
