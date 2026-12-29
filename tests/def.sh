#!/bin/bash
# Definition files of Apptainer: def.sh SILOBOX [APPTAINER]. With the last one, it also has to do the same with the
# image that comes out, and with the same file.
s=$1 a=$2 good=0 bad=0
export MSYS_NO_PATHCONV=1
folder=$(mktemp -d); trap 'rm -rf "$folder"' EXIT; here=$folder
command -v cygpath >/dev/null && here=$(cygpath -m "$folder")
check() {
    if [[ $3 == $2 ]]; then good=$((good + 1)); echo "ok   $1"; else bad=$((bad + 1)); echo "BAD  $1: wanted <$2>, got <$3>"; fi
}
mkdir -p "$folder/dir/in"; echo one > "$folder/a b"; echo two > "$folder/dir/in/two"; echo x1 > "$folder/x1"; echo x2 > "$folder/x2"
cat > "$folder/tool.def" <<'D'
Bootstrap: docker
From: alpine:{{ VERSION }}
Stage: build

%arguments
    VERSION=3.22
%post
    echo built > /made; mkdir -p /out/deep; echo deep > /out/deep/f

Bootstrap: docker
From: docker://alpine:3.22   # The one that stays

%files from build
    /made /opt/made
    /out
%files
    # A comment
    "a b" /opt/new/one
    dir /opt
    dir /opt/other
    x* /opt/
%post
    apk add --no-cache -q tzdata
    # It ends at the first thing that fails, and the rest is not lost.
    [ "$(id -u)" = 0 ]
    echo 'export LATER="from post"' >> $APPTAINER_ENVIRONMENT
%environment
    export TOOL="it's \"here\""
%runscript
    echo "$TOOL|$LATER|$*"
%startscript
    echo started
%labels
    Author Some Body
    Version "1.2"
%help
    How to use it.
%test
    [ -e /usr/share/zoneinfo/Europe/Madrid ] && echo it is tried
D
said=$($s build --no-cache -t def-test "$here/tool.def" 2>&1); check 'it is built' '*it is tried*' "$said"
check 'it runs' "it's \"here\"|from post|a  b c" "$($s run --rm def-test /.singularity.d/runscript 'a  b' c 2>&1)"
check 'without anything' "it's \"here\"|from post|" "$($s run --rm def-test 2>&1)"
check 'other programs see its variables' "from post" "$($s run --rm def-test sh -c 'echo $LATER' 2>&1)"
list='cd /opt; find . -type f | sort | xargs md5sum; cat /out/deep/f'
files=$($s run --rm def-test sh -c "$list" 2>&1)
check 'its files' "*./dir/in/two*./made*./new/one*./other/in/two*./x1*./x2*deep" "$(xargs <<< "$files")"
check 'nothing is left' 'no' "$($s run --rm def-test sh -c '[ -e /.singularity.d/files ] || echo no' 2>&1)"
check 'its labels' 'Some Body 1.2' "$($s inspect -f '{{.Config.Labels.Author}} {{.Config.Labels.Version}}' def-test 2>&1)"
check 'other values' '3.21*' "$($s build -q -t def-other --target build --build-arg VERSION=3.21 "$here/tool.def" >/dev/null 2>&1; $s run --rm def-other cat /etc/alpine-release)"
$s save -o "$here/t.sif" def-test
printf 'Bootstrap: localimage\nFrom: t.sif\n%%environment\n    export MORE=yes\n%%post\n    echo more > /more\n' > "$folder/more.def"
$s build -q -t def-more "$here/more.def" >/dev/null 2>&1
check 'from another image' "yes from post more" "$($s run --rm def-more sh -c 'echo $MORE $LATER $(cat /more)' 2>&1)"
printf 'Bootstrap: docker\nFrom: alpine\n%%post\n    false\n    true\n' > "$folder/bad.def"
check 'one that fails' '*failed with code 1*' "$($s build -t def-bad "$here/bad.def" 2>&1)"
printf 'Bootstrap: docker\nFrom: alpine\n%%setup\n    touch %s/OUT\n' "$folder" > "$folder/bad.def"
check 'nothing runs in this computer' '*out of any container*no' "$($s build -t def-bad "$here/bad.def" 2>&1; [ -e "$folder/OUT" ] || echo no)"
if [ -n "$a" ]; then
    check 'Apptainer runs what silobox made' "it's \"here\"|from post|a  b c" "$($a run "$here/t.sif" 'a  b' c 2>/dev/null)"
    check 'and its test' '*it is tried*' "$($a test "$here/t.sif" 2>/dev/null)"
    check 'and shows its help' '*How to use it.*' "$($a run-help "$here/t.sif" 2>/dev/null)"
    # It looks for the files from the current folder.
    (cd "$folder" && $a build theirs.sif tool.def > log 2>&1) || tail -n 15 "$folder/log"
    check 'Apptainer makes the same files' "$files" "$($a exec "$here/theirs.sif" sh -c "$list" 2>/dev/null)"
    check 'which silobox runs the same' "it's \"here\"|from post|d" "$($s run --rm "$here/theirs.sif" /.singularity.d/runscript d 2>/dev/null)"
fi
$s rmi -f def-test def-other def-more >/dev/null 2>&1
echo "$good good, $bad bad"; [ $bad = 0 ]
