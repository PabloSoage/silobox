# Runs in the image of the Dockerfile, as root. Says only what is not as in Linux.
bad() { echo "BAD: $1"; }
as() { su -s /bin/sh nobody -c "$1"; }
has() { as "$1 grep CapEff /proc/self/status" | grep -q "$2" || bad "$3"; }
[ "$(getcap /given/busybox)" = "/given/busybox cap_chown,cap_net_raw=ep" ] || bad "in the image: $(getcap /given/busybox)"
[ "$(getcap /copied/busybox)" = "/copied/busybox cap_chown,cap_net_raw=ep" ] || bad "copied: $(getcap /copied/busybox)"
[ "$(getfattr --absolute-names --only-values -n user.mine /given/busybox 2>/dev/null)" = hello ] || bad "its own"
has /given/busybox 0000000000002001 "what it gives"
has "" 0000000000000000 "what others do not"
# In a folder of the computer, if /tmp is one.
if [ -e /tmp/kept ]; then
    [ "$(getfattr --absolute-names --only-values -n user.kept /tmp/kept 2>/dev/null)" = yes ] || bad "it was not kept"
    [ "$(getcap /tmp/kept)" = "/tmp/kept cap_net_raw=p" ] || bad "its rights were not kept: $(getcap /tmp/kept)"
fi
echo x > /tmp/kept; setcap cap_net_raw=p /tmp/kept && setfattr -n user.kept -v yes /tmp/kept || bad "to give them"
long=$(head -c 3000 /dev/zero | tr '\0' x); setfattr -n user.long -v "$long" /tmp/kept || bad "a long one"
[ "$(getfattr --absolute-names --only-values -n user.long /tmp/kept)" = "$long" ] || bad "it is not all there"
touch /tmp/f; chmod 666 /tmp/f
as 'setcap cap_chown=ep /tmp/f' 2>/dev/null && bad "anybody gives rights"
as 'setfattr -n user.x -v 1 /tmp/f' || bad "who may write in it"
chmod 600 /tmp/f; as 'getfattr -n user.x /tmp/f' >/dev/null 2>&1 && bad "who may not read it"
setfattr -x user.x /tmp/f || bad "to take one away"
[ -z "$(getfattr /tmp/f 2>/dev/null)" ] || bad "it is still there"
setfattr -n trusted.x -v 1 /tmp/f 2>/dev/null && bad "those of the computer"
echo >> /given/busybox; [ -z "$(getcap /given/busybox)" ] || bad "changed, it still gives them"
chown nobody /copied/busybox; [ -z "$(getcap /copied/busybox)" ] || bad "of another, it still gives them"
true
