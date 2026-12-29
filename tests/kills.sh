# Inside a container: programs that are ended while they make others. None of those may be left without
# knowing what to do, and the container has to go on as before.
for r in $(seq 40); do
    p=
    for j in 1 2 3 4 5 6; do sh -c 'while :; do (:); done' & p="$p $!"; done
    usleep $((r * 37 % 9000)); kill -9 $p; wait 2>/dev/null
done
sleep 1
for i in $(seq 60); do sleep 0.1 & done; wait
# Not through a pipe: the shell that is going to be grep would be one of them.
ps -o stat,comm > /tmp/left
echo "still running: $(grep -c '^R.*sh$' /tmp/left)"
