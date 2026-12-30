#!/bin/bash
# Programs of MPI in containers that the MPI of the computer starts, one in each, as in clusters: mpi.sh SILOBOX [APPTAINER]
# With LAUNCH="srun --mpi=pmix" and an image in IMAGE it is for the nodes of a job of Slurm.
s=$(realpath "$1"); here=$(dirname "$(realpath "$0")"); good=0; bad=0
launch=${LAUNCH:-mpirun -n 2 --oversubscribe}
work=$(mktemp -d "${WORK:-$HOME}/mpi.XXXXXX"); trap 'rm -rf "$work"' EXIT
check() { if [[ $3 == $2 ]]; then good=$((good+1)); echo "ok   $1"; else bad=$((bad+1)); echo "BAD  $1: wanted <$2>, got <$3>"; fi; }
if [ -z "$IMAGE" ]; then
    IMAGE=$work/mpi.sif
    # The one that starts the others and the one of the image have to be of the same version: 4 or 5.
    mpirun --version 2>&1 | grep -q 'MPI) 4' && debian=bookworm || debian=trixie
    "$s" build -q --build-arg debian=$debian -t mpi-test "$here/mpi/mpi.def" > "$work/log" 2>&1 && "$s" save -o "$IMAGE" mpi-test || { cat "$work/log"; exit 1; }
    check "inside one container" "*4 ranks in 1 nodes*allreduce*" "$("$s" run --rm --shm-size 256m mpi-test mpirun --allow-run-as-root --oversubscribe -n 4 /opt/ring 2>&1)"
fi
"$s" run --mine "$IMAGE" true >/dev/null 2>&1
for turn in 1 2; do
    got=$(timeout -s KILL 300 $launch "$s" run --mine "$IMAGE" 2>&1); echo "$got"
    check "one in each container, $turn" "*ranks in *to the last*allreduce*" "$got"
    [ -n "$2" ] && { echo "== $2"; # Between containers of who is not root Open MPI 4 waits for ever.
        timeout -s KILL 60 $launch $2 run "$IMAGE" 2>&1 | grep -v "^INFO"; }
done
[ -z "$KEEP" ] && "$s" rmi mpi-test >/dev/null 2>&1
echo "$good good, $bad bad"
[ $bad -eq 0 ]
