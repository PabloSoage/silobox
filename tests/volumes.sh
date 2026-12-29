#!/bin/bash
# Checks what can be said of volumes, and building from what comes through the input.
# Usage: tests/volumes.sh SILOBOX
s=$1 failed=0
folder=$(mktemp -d "$HOME/volumes.XXXXXX"); here=$folder; command -v cygpath >/dev/null && here=$(cygpath -m "$folder")
clean() { "$s" compose -f "$here/compose.yaml" down -v; "$s" rm -f vt-one; "$s" volume rm vt-plain vt-there vt-gone vt-empty; "$s" rmi vt-built; rm -rf "$folder"; }
trap 'clean >/dev/null 2>&1' EXIT
check() { # name, what is expected (a pattern), what came
    case $3 in $2) echo "ok   $1" ;; *) echo "FAIL $1: $3"; failed=1 ;; esac
}
"$s" pull alpine >/dev/null 2>&1
mkdir "$folder/data" "$folder/gone" "$folder/project"; echo inside > "$folder/data/file"

check 'labels' vt-plain "$("$s" volume create --label team=red vt-plain 2>&1)"
check 'a folder elsewhere' vt-there "$("$s" volume create --label team=blue -o type=none -o o=bind -o "device=$here/data" vt-there 2>&1)"
check 'by label' vt-there "$("$s" volume ls --filter label=team=blue 2>&1)"
check 'by label, any' 'vt-plain*vt-there' "$("$s" volume ls --filter label=team --filter name=vt- 2>&1)"
check 'what inspect says' "red" "$("$s" volume inspect -f '{{.Labels.team}}' vt-plain 2>&1)"
check 'its place' "*data" "$("$s" volume inspect -f '{{.Mountpoint}}' vt-there 2>&1)"
check 'its files are seen' inside "$("$s" run --rm -v vt-there:/x alpine sh -c 'cat /x/file; echo back > /x/other' 2>&1)"
check 'and what is written is there' back "$(cat "$folder/data/other" 2>&1)"
"$s" run -d --name vt-one -v vt-there:/x alpine sleep 100 >/dev/null 2>&1
check 'one that is used stays' '*is used by*' "$("$s" volume rm vt-there 2>&1)"
"$s" rm -f vt-one >/dev/null 2>&1
check 'the same name for another folder' '*already a volume*' "$("$s" volume create vt-there 2>&1)"
"$s" volume rm vt-there >/dev/null 2>&1
check 'its files outlive it' inside "$(cat "$folder/data/file" 2>&1)"
check 'it is gone' '' "$("$s" volume ls --filter name=vt-there 2>&1)"
"$s" volume create vt-there >/dev/null 2>&1
check 'and forgotten' '' "$("$s" run --rm -v vt-there:/x alpine ls /x 2>&1)"
mkdir "$folder/empty"; "$s" volume create -o type=none -o "device=$here/empty" vt-empty >/dev/null 2>&1
"$s" run --rm -v vt-empty:/etc/apk alpine true >/dev/null 2>&1
check 'an empty one starts with what the image has' '*world*' "$(ls "$folder/empty" 2>&1)"
"$s" volume create -o type=none -o "device=$here/gone" vt-gone >/dev/null 2>&1; rmdir "$folder/gone"
check 'a folder that is not there' '*which is not there*' "$("$s" run --rm -v vt-gone:/x alpine true 2>&1)"
for bad in 'type=nfs -o device=:/x' 'type=tmpfs -o device=tmpfs' 'size=1g'; do
    # Each word on its own.
    # shellcheck disable=SC2086
    check "not taken: $bad" 'silobox: a volume*' "$("$s" volume create -o $bad vt-bad 2>&1 | head -n 1)"
done
check 'another driver' '*only `local`*' "$("$s" volume create -d nfs vt-bad 2>&1)"

cat > "$folder/compose.yaml" <<'C'
name: vt
services:
  one:
    image: alpine
    command: sh -c 'echo composed > /x/composed'
    volumes: ['data:/x']
volumes:
  data:
    labels: [team=green]
    driver_opts: {type: none, o: bind, device: ./project}
C
"$s" compose -f "$here/compose.yaml" up >/dev/null 2>&1
check 'compose' composed "$(cat "$folder/project/composed" 2>&1)"
check 'labels in compose' vt_data "$("$s" volume ls --filter label=team=green 2>&1)"
"$s" compose -f "$here/compose.yaml" down -v >/dev/null 2>&1
check 'down -v leaves the folder' composed "$(cat "$folder/project/composed" 2>&1)"

printf 'FROM alpine\nRUN echo from the input > /got\n' | "$s" build -q -t vt-built - >/dev/null 2>&1
check 'a Dockerfile through the input' 'from the input' "$("$s" run --rm vt-built cat /got 2>&1)"
printf 'FROM alpine\nCOPY file /got\n' > "$folder/data/Dockerfile"
tar -czf - -C "$folder/data" . | "$s" build -t vt-built - >/dev/null 2>&1
check 'an archive' inside "$("$s" run --rm vt-built cat /got 2>&1)"
printf 'FROM alpine\nCOPY other /got\n' | "$s" build -t vt-built -f - "$here/data" >/dev/null 2>&1
check 'only the Dockerfile' back "$("$s" run --rm vt-built cat /got 2>&1)"
exit $failed
