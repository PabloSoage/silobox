#!/usr/bin/env bash
# Volumes that are mounted while a container has them: in memory, by NFS and by SMB. Those of other computers need root,
# and are only tried with `--servers`: it makes this computer one of them, so only for one that is thrown away.
set -uo pipefail
s=${1:-silobox} servers=${2:-} bad=0
image=${IMAGE:-alpine}
check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: $2"; bad=1; fi; }
in_it() { "$s" run --rm -v "$1:/d" "$image" sh -c "$2" 2>&1; }

"$s" volume rm t-memory t-nfs t-smb > /dev/null 2>&1
"$s" volume create -o type=tmpfs -o device=tmpfs -o o=size=2m t-memory > /dev/null 2>&1
check "memory, written" "$(in_it t-memory 'echo hello > /d/a; cat /d/a')" hello
check "memory, gone" "$(in_it t-memory 'ls /d')" ""
"$s" run -d --rm --name t-one -v t-memory:/d "$image" sh -c 'echo hello > /d/a; sleep 60' > /dev/null
check "memory, shared" "$(in_it t-memory 'for i in 1 2 3 4 5; do [ -e /d/a ] && break; sleep 0.2; done; cat /d/a')" hello
check "memory, still there" "$("$s" exec t-one cat /d/a)" hello
"$s" rm -f t-one > /dev/null
check "memory, gone with the last one" "$(in_it t-memory 'ls /d')" ""
[ "$(uname -s)$(id -u)" != Linux0 ] || check "memory, its size" "$(in_it t-memory 'head -c 3000000 /dev/zero > /d/a 2> /dev/null; stat -c %s /d/a')" 2097152

kinds="nfs smb"
if [ "$servers" = --servers ] && [ "$(uname -s)" = Darwin ]; then
    # Here it is the user who mounts it, without root.
    kinds=nfs
    shares=$(mktemp -d /Users/Shared/t-XXXXXX)
    echo "$shares -mapall=$(id -u):$(id -g) localhost" | sudo tee /etc/exports > /dev/null
    sudo nfsd enable > /dev/null 2>&1; sudo nfsd restart
    # Who mounts it asks for the one that remembers the locks too, that starts later.
    for _ in $(seq 60); do rpcinfo -p 127.0.0.1 2> /dev/null | grep -q status && rpcinfo -p 127.0.0.1 | grep -q nfs && break; sleep 0.5; done
elif [ "$servers" = --servers ]; then
    shares=$(mktemp -d /srv/t-XXXXXX)
    chmod 777 "$shares"
    echo "$shares 127.0.0.1(rw,no_root_squash,insecure,no_subtree_check,fsid=7)" > /etc/exports
    systemctl restart nfs-kernel-server; exportfs -ra
    printf '[global]\nmap to guest = never\n[data]\npath = %s\nread only = no\nforce user = root\n' "$shares" > /etc/samba/smb.conf
    id t-user > /dev/null 2>&1 || useradd -M t-user
    printf 'secret\nsecret\n' | smbpasswd -s -a t-user > /dev/null; systemctl restart smbd
fi
if [ "$servers" = --servers ]; then
    echo there > "$shares/file"
    "$s" volume create -o type=nfs -o "o=addr=127.0.0.1,rw$([ "$(uname -s)" = Darwin ] || echo ,nfsvers=4)" -o "device=:$shares" t-nfs > /dev/null
    "$s" volume create -o type=cifs -o o=username=t-user,password=secret -o device=//127.0.0.1/data t-smb > /dev/null
    for one in $kinds; do
        check "$one, read" "$(in_it t-$one 'cat /d/file')" there
        in_it t-$one "echo $one > /d/$one"
        check "$one, written" "$(cat "$shares/$one")" $one
        check "$one, not mounted after" "$(mount | grep -c "mounts/t-$one")" 0
        "$s" run -d --rm --name t-one -v t-$one:/d "$image" sleep 60 > /dev/null
        check "$one, by two" "$(in_it t-$one "cat /d/$one")" $one
        check "$one, still there" "$("$s" exec t-one cat /d/$one)" $one
        "$s" volume rm t-$one > /dev/null 2>&1; check "$one, in use" $? 125
        "$s" rm -f t-one > /dev/null
        check "$one, its password" "$("$s" volume inspect t-$one | grep -c secret)" 0
        "$s" volume rm t-$one > /dev/null; check "$one, deleted" $? 0
        check "$one, its files stay" "$(cat "$shares/file" "$shares/$one" | tr '\n' ' ')" "there $one "
    done
    "$s" volume create -o type=nfs -o o=addr=127.0.0.1 -o device=:/nowhere t-nfs > /dev/null
    "$s" run --rm -v t-nfs:/d "$image" true > /dev/null 2>&1; check "one that is not there" $? 125
    check "and nothing is left" "$("$s" ps -aq)" ""
    "$s" volume rm t-nfs t-smb > /dev/null 2>&1
fi
"$s" volume rm t-memory > /dev/null; check "deleted" $? 0
exit $bad
