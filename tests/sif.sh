#!/bin/bash
# Images of Apptainer: sif.sh SILOBOX [APPTAINER]. Without the last one only those of silobox are tried.
s=$1 a=$2 good=0 bad=0
here=$(mktemp -d); trap 'rm -rf "$here"' EXIT
command -v cygpath >/dev/null && here=$(cygpath -m "$here")
check() {
    if [[ $3 == $2 ]]; then good=$((good + 1)); echo "ok   $1"; else bad=$((bad + 1)); echo "BAD  $1: wanted <$2>, got <$3>"; fi
}
same='cd /; find usr bin sbin lib -type f | sort | xargs md5sum | md5sum; find usr bin sbin lib -type l | sort | xargs -n 1 readlink | md5sum'

mkdir "$here/x"
cat > "$here/x/Dockerfile" <<'D'
FROM alpine
RUN dd if=/dev/urandom of=/usr/large bs=1000 count=700 && ln /usr/large /usr/same && ln /usr/large /usr/third && mkdir /usr/empty && \
    dd if=/dev/zero of=/usr/holes bs=1000 count=900 && chmod 4750 /usr/holes && adduser -D somebody && chown somebody /usr/same
ENV A="one 'two' \$three" B=2
ENTRYPOINT ["echo", "it's"]
CMD ["a b", "$HOME"]
D
$s build -q -t sif-test "$here/x" >/dev/null; $s save -o "$here/t.sif" sif-test
check 'what it does' "it's a b \$HOME" "$($s run --rm "$here/t.sif" 2>/dev/null)"
check 'its arguments' "it's c" "$($s run --rm "$here/t.sif" c)"
check 'its variables' "one 'two' \$three 2" "$($s run --rm --entrypoint sh "$here/t.sif" -c 'echo "$A $B"')"
check 'its files' "$($s run --rm --entrypoint sh sif-test -c "$same")" "$($s run --rm --entrypoint sh "$here/t.sif" -c "$same")"
look='stat -c "%a %s %U" /usr/holes /usr/large /usr/same | xargs'
check 'whose they are' "$($s run --rm --entrypoint sh sif-test -c "$look")" "$($s run --rm --entrypoint sh "$here/t.sif" -c "$look")"
check 'names of the same file' 1 "$($s run --rm --entrypoint sh "$here/t.sif" -c 'stat -c %i /usr/large /usr/same /usr/third | sort -u | wc -l')"
check 'load' 'localhost/sif/t:latest' "$($s load "$here/t.sif")"
head -c 90000 "$here/t.sif" > "$here/cut.sif"
check 'one that is cut' '*cut*' "$($s run --rm "$here/cut.sif" 2>&1)"
echo no > "$here/no.sif"
check 'what is not one' '*not an image of Apptainer*' "$($s run --rm "$here/no.sif" 2>&1)"

if [ -n "$a" ]; then
    export APPTAINER_CACHEDIR=$here/cache
    check 'its run, there' "it's a b \$HOME" "$($a -q run "$here/t.sif" 2>/dev/null)"
    check 'its arguments, there' "it's c" "$($a -q run "$here/t.sif" c 2>/dev/null)"
    check 'its variables, there' "one 'two' \$three 2" "$($a -q exec "$here/t.sif" sh -c 'echo "$A $B"' 2>/dev/null)"
    # What only root can read is not looked at.
    some='cd /; find usr bin sbin lib -type f ! -name holes | sort | xargs md5sum | md5sum'
    check 'its files, there' "$($s run --rm --entrypoint sh sif-test -c "$some")" "$($a -q exec "$here/t.sif" sh -c "$some" 2>/dev/null)"
    cat > "$here/r.def" <<'D'
Bootstrap: docker
From: alpine
%environment
    export GREETING=hello
%runscript
    echo "$GREETING from it: $@"
D
    $a -q build "$here/r.sif" "$here/r.def" >/dev/null 2>&1; $a -q build "$here/p.sif" docker://python:3.13-alpine >/dev/null 2>&1
    if [ -f "$here/r.sif" ]; then
        check 'one from there' 'hello from it: ' "$($s run --rm "$here/r.sif" 2>/dev/null)"
        check 'a command in it' hello "$($s run --rm "$here/r.sif" sh -c 'echo $GREETING')"
    else
        echo 'skip one with a recipe: Apptainer cannot make it here'
    fi
    check 'its Python' '3.13.*' "$($s run --rm "$here/p.sif" python3 -c 'import os; print(os.environ["PYTHON_VERSION"])' 2>/dev/null)"
    check 'its files' "$($a -q exec "$here/p.sif" sh -c "$same" 2>/dev/null)" "$($s run --rm "$here/p.sif" sh -c "$same")"
fi
$s images | awk '$1 ~ /^localhost\/sif\/(t|r|p|cut):/ {print $1}' | xargs -r "$s" rmi >/dev/null; $s rmi sif-test >/dev/null
echo "$good good, $bad bad"; [ $bad = 0 ]
