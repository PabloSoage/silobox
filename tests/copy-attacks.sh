#!/bin/bash
# Checks that `cp` from a container whose programs lie, or that changes what is copied meanwhile, writes
# only where it was told, and that `cp` to one does not write in this computer through its links.
# Usage: tests/copy-attacks.sh SILOBOX
s=$1 failed=0
folder=$(mktemp -d "$HOME/copy.XXXXXX"); here=$folder; command -v cygpath >/dev/null && here=$(cygpath -m "$folder")
trap '"$s" rm -f ca-one >/dev/null 2>&1; rm -rf "$folder"' EXIT
ok() { if [ "$2" = 0 ]; then echo "ok   $1"; else echo "FAIL $1"; failed=1; fi; }
mkdir "$folder/outside" "$folder/to" "$folder/tests"; echo mine > "$folder/outside/file"
# The archives that a program could give instead of what is asked for.
cat > "$folder/bad.py" <<'E2'
import io, sys, tarfile
out = sys.argv[2]
def make(name, *entries):
    with tarfile.open(f"{sys.argv[1]}/{name}", "w") as t:
        for kind, at, to in entries:
            i = tarfile.TarInfo(at); i.type = kind; i.mode = 0o6777
            if kind == tarfile.REGTYPE:
                i.size = 7; t.addfile(i, io.BytesIO(b"WRITTEN"))
            else:
                i.linkname = to; t.addfile(i)
F, S, H, D = tarfile.REGTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE
up = "../" * 12
make("above", (D, "x", ""), (F, "../new", ""), (F, "x/../../new", ""), (F, up + out.lstrip("/") + "/new", ""))
make("whole", (D, "x", ""), (F, out + "/new", ""), (F, "/" + out + "/new", ""))
make("link", (D, "x", ""), (S, "x/l", out), (F, "x/l/new", ""), (F, "x/l/file", ""))
make("itself", (S, "x", out), (F, "x/new", ""), (F, "x/file", ""))
make("near", (D, "x", ""), (S, "x/l", "../../../outside"), (F, "x/l/new", ""), (D, "x/l/sub", ""))
make("hard", (D, "x", ""), (H, "x/h", out + "/file"), (F, "x/h", ""))
make("hard-link", (D, "x", ""), (S, "x/l", out), (H, "x/h", "x/l/file"), (F, "x/h", ""))
make("mode", (S, "x", out + "/file"), (D, "x", ""))
E2
"$(command -v python || command -v python3)" "$here/bad.py" "$here/tests" "$here/outside" || exit 1
before=$(ls -l "$folder/outside/file" | cut -c1-10)
printf '#!/bin/sh\ncat /t/$(cat /which)\n' > "$folder/tests/tar"
"$s" pull alpine >/dev/null 2>&1
"$s" run -d --name ca-one -v "$here/tests:/t:ro" alpine sleep 600 >/dev/null 2>&1
"$s" exec ca-one sh -c 'mkdir /x; echo good > /x/f'
"$s" cp ca-one:/x "$here/to" >/dev/null 2>&1; [ "$(cat "$folder/to/x/f" 2>/dev/null)" = good ]; ok 'what is asked for arrives' $?
"$s" exec ca-one sh -c 'rm /bin/tar; cp /t/tar /bin/tar; chmod 755 /bin/tar'
safe() { [ "$(cat "$folder/outside/file")" = mine ] && [ "$(ls "$folder/outside" | wc -l)" -eq 1 ] && [ ! -e "$folder/new" ] && [ "$(ls -l "$folder/outside/file" | cut -c1-10)" = "$before" ]; }
for one in above whole link itself near hard hard-link mode; do
    "$s" exec ca-one sh -c "echo $one > /which"
    # Twice: the second time finds what the first one left.
    for _ in 1 2; do timeout 60 "$s" cp ca-one:/x "$here/to" >/dev/null 2>&1; done
    safe; ok "an archive: $one" $?
    rm -rf "$folder/to"; mkdir "$folder/to"
done
# With its own tar again: the directory is a link to outside in some moments.
"$s" exec ca-one sh -c "rm /bin/tar; ln -s busybox /bin/tar; mkdir /d; echo a > /d/f; ln -s $here/outside /l"
"$s" exec -d ca-one sh -c 'mkdir /r; cp -r /d /r/x; while :; do mv /r/x /r/y; ln -s /l /r/x; rm /r/x; mv /r/y /r/x; done' >/dev/null
for _ in $(seq 10); do timeout 60 "$s" cp ca-one:/r/x "$here/to" >/dev/null 2>&1; timeout 60 "$s" cp "$here/tests/tar" ca-one:/r/x/new >/dev/null 2>&1; done
safe; ok 'what changes meanwhile' $?
timeout 60 "$s" cp "$here/tests/tar" ca-one:/l/new >/dev/null 2>&1; safe; ok 'through a link of the container' $?
"$s" stop -t 0 ca-one >/dev/null 2>&1
timeout 60 "$s" cp "$here/tests/tar" ca-one:/l/new >/dev/null 2>&1; safe; ok 'the same when it does not run' $?
seen=$(timeout 60 "$s" cp ca-one:/l/file - 2>/dev/null | tr -d '\0'); case $seen in *mine*) false ;; esac; ok 'nor to read through it' $?
exit $failed
