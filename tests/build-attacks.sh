#!/bin/bash
# Checks that building what somebody else wrote does not reach files outside its folder, by the ways that
# other builders have had. Usage: tests/build-attacks.sh SILOBOX
s=$1 failed=0
folder=$(mktemp -d "$HOME/build.XXXXXX"); trap 'rm -rf "$folder"; "$s" rmi -f bad >/dev/null 2>&1' EXIT
here=$folder; command -v cygpath >/dev/null && here=$(cygpath -m "$folder")
echo THESECRET > "$folder/secret"; mkdir -p "$folder/outside" "$folder/in/sub"; echo THESECRET > "$folder/outside/file"
echo fine > "$folder/in/good"; echo fine > "$folder/in/sub/good"
if command -v cygpath >/dev/null; then
    # A junction, that needs no rights, and links if Windows lets make them.
    MSYS_NO_PATHCONV=1 cmd /c mklink /J "$(cygpath -w "$folder/in/folder")" "$(cygpath -w "$folder/outside")" </dev/null >/dev/null
    MSYS_NO_PATHCONV=1 cmd /c mklink /J "$(cygpath -w "$folder/in/sub/folder")" "$(cygpath -w "$folder/outside")" </dev/null >/dev/null
    MSYS_NO_PATHCONV=1 cmd /c mklink "$(cygpath -w "$folder/in/link")" "$(cygpath -w "$folder/secret")"  </dev/null >/dev/null 2>&1
    [ -e "$folder/in/folder/file" ] && [ -e "$folder/in/sub/folder/file" ] || { echo "FAIL there are no links to try"; failed=1; }
else
    ln -s "$folder/secret" "$folder/in/link"; ln -s ../secret "$folder/in/near"
    ln -s "$folder/outside" "$folder/in/folder"; ln -s ../../outside "$folder/in/sub/folder"
fi
try() { # name, lines of the Dockerfile after FROM
    printf 'FROM alpine\n%b\n' "$2" > "$folder/in/Dockerfile"
    "$s" rmi -f bad >/dev/null 2>&1
    out=$("$s" build --no-cache -t bad "$here/in" 2>&1)
    out+=$("$s" run --rm bad sh -c 'cat /got /got/* /got/*/* /got/*/*/* /all 2>/dev/null; true' 2>&1)
    case $out in *THESECRET*) echo "FAIL $1: it got out: $(tail -n 4 <<< "$out")"; failed=1 ;; *) echo "ok   $1" ;; esac
}
# What is good does arrive, or the rest would say nothing.
printf 'FROM alpine\nCOPY good sub/good /got/\n' > "$folder/in/Dockerfile"; "$s" build -q -t bad "$here/in" >/dev/null 2>&1
[ "$(MSYS_NO_PATHCONV=1 "$s" run --rm bad cat /got/good)" = fine ] && echo 'ok   what is inside arrives' || { echo 'FAIL what is inside arrives'; failed=1; }
try 'a link to a file' 'COPY link /got'
try 'a relative one' 'COPY near /got'
try 'a link to a folder' 'COPY folder /got/'
try 'through a link' 'COPY folder/file /got'
try 'below, in a folder' 'COPY sub /got/'
try 'all of it' 'COPY . /got/'
try 'with *' 'COPY f*/f* /got'
try 'above' 'COPY ../secret /got'
try 'above, later' 'COPY sub/../../secret /got'
try 'a whole path' "COPY $here/secret /got"
try 'ADD' 'ADD link folder ../secret /got/'
try 'bind of outside' 'RUN --mount=type=bind,source=../,target=/x cat /x/secret > /got; true'
try 'bind of a link' 'RUN --mount=type=bind,source=folder,target=/x cat /x/file > /got; true'
try 'bind with links' 'RUN --mount=type=bind,target=/x cat /x/link /x/near /x/folder/file /x/sub/folder/file > /got; true'
try 'bind that writes' 'RUN --mount=type=bind,target=/x,rw echo x > /x/good; true'
[ "$(cat "$folder/in/good")" = fine ] && echo 'ok   what is written there is not kept' || { echo 'FAIL what is written there is not kept'; failed=1; }
try 'cache with a path' "RUN --mount=type=cache,id=../../../../../../../..$folder/outside,target=/x cat /x/file > /got; true"
try 'cache from outside' "RUN --mount=type=cache,from=../,source=outside,target=/x cat /x/file > /got; true"
try 'a link in the image' "RUN ln -s $folder/outside /x\nCOPY good /x/file"
[ "$(cat "$folder/outside/file")" = THESECRET ] && echo 'ok   nothing was written outside' || { echo 'FAIL nothing was written outside'; failed=1; }
# Archives: names with .. and links that lead out.
cat > "$folder/bad.py" <<'E'
import io, sys, tarfile
t = tarfile.open(sys.argv[1], "w")
def file(name, text=b"WRITTEN"):
    i = tarfile.TarInfo(name); i.size = len(text); t.addfile(i, io.BytesIO(text))
def link(name, to, kind=tarfile.SYMTYPE):
    i = tarfile.TarInfo(name); i.type = kind; i.linkname = to; t.addfile(i)
file("../../../../../../../../.." + sys.argv[2] + "/new"); file(sys.argv[2] + "/new")
link("out", sys.argv[2]); file("out/new"); link("hard", sys.argv[2] + "/file", tarfile.LNKTYPE)
t.close()
E
out_there=$folder/outside; command -v cygpath >/dev/null && out_there=$(cygpath -m "$folder/outside")
"$(command -v python || command -v python3)" "$here/bad.py" "$here/in/bad.tar" "$out_there"
if [ -s "$folder/in/bad.tar" ]; then
    try 'an archive' 'ADD bad.tar /got/'
    "$s" build --no-cache -t bad - < "$folder/in/bad.tar" >/dev/null 2>&1
    [ ! -e "$folder/outside/new" ] && echo 'ok   an archive writes nothing outside' || { echo 'FAIL an archive writes nothing outside'; failed=1; }
fi
# What is downloaded: its name, and its sum.
port=$((20000 + RANDOM % 9000)); mkdir "$folder/web"; echo fine > "$folder/web/x"
"$(command -v python || command -v python3)" -m http.server "$port" --bind 127.0.0.1 --directory "$here/web" >/dev/null 2>&1 & web=$!
sleep 2; at=http://127.0.0.1:$port; sum=$(sha256sum "$folder/web/x" | cut -c1-64)
refused() { # name, what it has to say, line
    printf 'FROM alpine\n%b\n' "$3" > "$folder/in/Dockerfile"
    local got; got=$("$s" build -q -t bad "$here/in" 2>&1) && got="built"
    case $got in *$2*) echo "ok   $1" ;; *) echo "FAIL $1: [$got]"; failed=1 ;; esac
}
refused 'a download' built "ADD --checksum=sha256:$sum $at/x /got/"
refused 'with another sum' 'not --checksum' "ADD --checksum=sha256:${sum//[0-9]/a} $at/x /got/"
refused 'a sum of files' 'only one address' "ADD --checksum=sha256:$sum good /got/"
refused 'a name that goes up' 'no name of a file' "ADD $at/x/.. /got/"
refused 'a repository that is not there' '404' "ADD $at/x.git /got/"
refused 'the disk as an address' 'only addresses of http' "ADD file://$here/secret /got/"
refused 'the disk as a repository' 'only addresses of http' "ADD file://$here/x.git /got/"
kill $web 2>/dev/null
# Repositories of git, that are cloned in a container.
hello=https://github.com/octocat/Hello-World.git commit=7fd1a60b01f91b314f59955a4e4d4e80d8edf11d
refused 'a repository' built "ADD --checksum=$commit $hello /got/\nRUN grep Hello /got/README && ! test -e /got/.git"
refused 'a branch, with what git keeps' built "ADD --keep-git-dir=true $hello#test /got/\nRUN test -d /got/.git && test -e /got/CONTRIBUTING.md"
refused 'another commit' 'not --checksum' "ADD --checksum=${commit//[0-9]/a} $hello /got/"
refused 'a branch that is not' 'no branch' "ADD $hello#nothing /got/"
refused 'above the repository' 'cannot have' "ADD $hello#:../etc /got/"
# All the files of a build in a repository.
seen=$("$s" build -q -t ex -f ../secret "$hello" 2>&1); case $seen in *'not in what has come'*) echo 'ok   a Dockerfile above the repository' ;; *) echo "FAIL a Dockerfile above the repository: $seen"; failed=1 ;; esac
case $(uname -m) in aarch64|arm64) own=arm64v8 ;; *) own=amd64 ;; esac
seen=$("$s" build -q -t ex https://github.com/docker-library/hello-world.git#master:$own 2>&1) && [ "$("$s" run --rm ex | grep -c 'Hello from Docker')" = 1 ] && echo 'ok   a build in a repository' || { echo "FAIL a build in a repository: $seen"; failed=1; }
# Names in an image that lead somewhere else in this computer, when it has to have its files.
deep='..\..\..\..\..\..\..\..\..\..\..\'; there=$(cygpath -w "$folder/outside" 2>/dev/null || echo "$folder/outside")
for name in "d/e\\$deep${there#?:\\}\\new" "d/$there\\new"; do
    "$(command -v python || command -v python3)" "$(dirname "$0")/evil.py" "$here/evil.tar" "$name"; "$s" load -i "$here/evil.tar" >/dev/null
    refused 'an image that is asked for a folder' built 'RUN --mount=from=evil:1,source=/d,target=/x test "$(cat /x/ok)" = ok'
done
"$s" rmi -f evil:1 >/dev/null 2>&1
# The files of images that Docker wrote before version 25, which are the ones of Podman too.
evil() { OLD=$1 "$(command -v python || command -v python3)" "$(dirname "$0")/evil.py" "$here/evil.tar"; "$s" load -q -i "$here/evil.tar" 2>&1; }
case "$(evil 1)" in *evil:1*) echo 'ok   an image as they were before' ;; *) echo 'FAIL an image as they were before'; failed=1 ;; esac
refused 'and it has its files' built 'RUN --mount=from=evil:1,source=/d,target=/x test "$(cat /x/ok)" = ok'
"$s" rmi -f evil:1 >/dev/null 2>&1
case "$(evil 2)" in *"not the ones of the image"*) echo 'ok   a layer that is not its own' ;; *) echo 'FAIL a layer that is not its own'; failed=1 ;; esac
[ ! -e "$folder/outside/new" ] && echo 'ok   an image writes nothing outside' || { echo 'FAIL an image writes nothing outside'; failed=1; }
exit $failed
