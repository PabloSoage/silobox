#!/bin/sh
# Run inside of a container of alpine, with debug.c beside: what debuggers see of a program.
# The same has to come out of Linux itself and of silobox on other systems.
here=$(dirname "$0")
apk add -q gcc musl-dev musl-dbg gdb strace && gcc -g -O0 -pthread -o /t "$here/debug.c" || exit 1
cd /
limit="timeout -s KILL 60"
look() { $limit gdb -q -batch -ex "set debuginfod enabled off" -ex "handle SIGUSR1 nostop" "$@" 2>&1; }
check() {
    now=$(cut -d. -f1 /proc/uptime); took=$((now - ${last:-now})); last=$now
    # shellcheck disable=SC2254
    case "$3" in $2) echo "ok   $1, $took s" ;; *) echo "FAIL $1, $took s: $3" ;; esac
}
one=$(look -ex "break add" -ex run -ex bt -ex delete -ex "watch total" -ex continue -ex delete \
    -ex "set var total=100" -ex finish -ex "stepi 5" -ex "print total" -ex continue /t)
check breakpoint "*Breakpoint 1, add (a=1, b=0)*#1 *main (*" "$one"
check watch "*Old value = 0*New value = 1*" "$one"
check change "*Value returned is*= 3*= 100*x 18 total 105*hits 1 child 4*exited with code 07*" "$one"
check fault "*SIGSEGV*main (*debug.c:3[0-9]*" "$(look -ex run -ex bt --args /t bad)"
check threads "*Thread 2*work (*  1 *\* 2 *" "$(look -ex "break work" -ex run -ex "info threads" /t)"
check signals "*received signal SIGUSR1*hits 1 child 4*" \
    "$(look -ex "handle SIGUSR1 stop print" -ex run -ex continue /t)"
# Each instruction, until the function ends.
check instructions "steps [1-3][0-9] in add" "$(look -ex "break *add" -ex run -ex "python
n = 0
while gdb.selected_frame().name() != 'main':
    gdb.execute('stepi', to_string=True)
    n += 1
print('steps', n, 'in add')" /t | grep steps)"
$limit strace -f -o /o /t > /out
check strace "7 x 18*exit_group(7)*SIGUSR1*exited with 4*exited with 7*" \
    "$? $(cat /out) $(grep 'exit_group(7)' /o) $(grep -e '--- SIGUSR1' /o) $(grep 'exited with' /o | tail -n 2)"
$limit strace -o /o gdb -q -batch -ex "set debuginfod enabled off" -ex "handle SIGUSR1 nostop" -ex run /t > /out 2>&1
check "one in another" "*child 4*exited with code 07*" "$(cat /out)"
# Some systems only let a program look at those that it starts.
if [ "$(cat /proc/sys/kernel/yama/ptrace_scope 2> /dev/null || echo 0)" = 0 ]; then
    /t wait > /out & one=$!
    sleep 0.3
    check attach "*main (*Old value*New value*detached*" \
        "$(look -ex bt -ex "watch count" -ex continue -ex delete -ex "set var stop_now=1" -ex detach -p $one)"
    wait $one
    check "after it" "0 freed" "$? $(cat /out)"
    /t wait > /out & one=$!
    sleep 0.2
    timeout -s INT 1 strace -o /o -p $one 2> /dev/null
    { kill $one; wait $one; } 2> /dev/null
    check "strace -p" "*nanosleep*" "$(tail -n 5 /o)"
fi
