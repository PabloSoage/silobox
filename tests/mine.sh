#!/bin/bash
# Containers that are one more program of who runs them, on Linux: mine.sh SILOBOX. Not as root.
s=$(realpath "$1") good=0 bad=0
check() {
    if [[ $3 == $2 ]]; then good=$((good + 1)); echo "ok   $1"; else bad=$((bad + 1)); echo "BAD  $1: wanted <$2>, got <$3>"; fi
}
export HOME=$(mktemp -d); out=$(mktemp -d); trap 'chmod -R u+w "$HOME" "$out"; rm -rf "$HOME" "$out"; $s rm -f mine-1 >/dev/null 2>&1' EXIT
export XDG_DATA_HOME=${SILOBOX_TEST_DATA:-$(mktemp -d)}
me=$(id -un) user=$(id -u) group=$(id -g)
mkdir -p "$HOME/a b"; echo mine > "$HOME/a b/f"; cd "$HOME/a b"
run() { $s run --rm "$@" 2>&1; }
for _ in 1 2 3; do $s pull alpine >/dev/null 2>&1 && break; sleep 5; done
# The first time it also unpacks it, and says so.
$s run --rm alpine true >/dev/null 2>&1
check 'who' "$me $user $group" "$(run --mine alpine sh -c 'echo $(id -un) $(id -u) $(id -g)')"
check 'where' "$HOME/a b" "$(run --mine alpine pwd)"
check 'files' "mine $me" "$(run --mine alpine sh -c 'echo $(cat f) $(stat -c %U f)')"
run --mine alpine sh -c 'echo new > made; mkdir -m 700 d; ln -s f l; echo x > ~/up' >/dev/null
check 'made' "new $user $user $user" "$(cat made) $(stat -c %u made d "$HOME/up" | xargs)"
check 'the same computer' "$(uname -n) yes" "$(run --mine alpine sh -c 'echo $(uname -n) $([ $$ -gt 1 ] && echo yes)')"
check 'variables' "$HOME $me 3" "$(SLURM_PROCID=3 run --mine alpine sh -c 'echo $HOME $USER $SLURM_PROCID')"
check 'for Apptainer' 'yes' "$(APPTAINERENV_THIS=yes run --mine alpine sh -c 'echo $THIS')"
check 'no rights' '0000000000000000 0000000000000000' "$(run --mine alpine sh -c 'grep -E "Cap(Prm|Eff)" /proc/self/status | cut -f2 | xargs')"
check 'the files of others' 'no no 640' "$(run --mine alpine sh -c 'cd /tmp; echo > a; chown 5 a 2>/dev/null || echo no; chown 0 /etc/hostname /etc/motd 2>/dev/null || echo no; chmod 640 a; stat -c %a a' | xargs)"
cd "$out"; check 'elsewhere' "$out" "$(run --mine alpine sh -c 'echo > here; pwd')"; check 'made there' "$user" "$(stat -c %u here)"
cd /usr; check 'where the image has its own' "$HOME" "$(run --mine alpine pwd)"; cd "$HOME"
$s run -d --mine --name mine-1 nginx:alpine sleep 60 >/dev/null 2>&1
check 'exec' "$user $me" "$($s exec mine-1 sh -c 'echo $(id -u) $(whoami)' 2>&1)"
check 'its network' "$(ls /sys/class/net | xargs)" "$($s exec mine-1 ls /sys/class/net | xargs)"
check 'with a user' '*does not go*' "$(run --mine -u 5 alpine true)"
echo "$good good, $bad bad"; [ $bad = 0 ]
