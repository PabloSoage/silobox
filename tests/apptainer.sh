#!/bin/bash
# Apptainer, called as `docker` is, for speed.sh and hpc.sh. Its files go to $APPTAINER_FILES. What a
# container writes goes to a folder that stays, as in the others, or to memory with APPTAINER_MEMORY=1.
at=${APPTAINER_FILES:-$HOME/apptainer-files}; mkdir -p "$at"
program=$(command -v apptainer || command -v singularity)
file() { echo "$at/$(echo "$1" | tr '/:' '__').sif"; }
have() { [ -e "$(file "$1")" ] || "$program" -s build "$(file "$1")" "docker://$1"; }
what=$1; shift
case $what in
pull) have "$1" ;;
run)
    options=() name='' behind=''
    while :; do
        case $1 in
        --rm) shift ;;
        -d) behind=1; shift ;;
        --name) name=$2; shift 2 ;;
        # It has the network of the computer.
        -p) shift 2 ;;
        -v) options+=(-B "$2"); shift 2 ;;
        --gpus) options+=(--nv); shift 2 ;;
        --network) [ "$2" = none ] && options+=(--net --network none); shift 2 ;;
        *) break ;;
        esac
    done
    image=$1; shift; have "$image" || exit
    if [ -n "$behind" ]; then
        if [ -n "$APPTAINER_MEMORY" ]; then options+=(--writable-tmpfs)
        else mkdir -p "$at/$name.overlay"; options+=(--overlay "$at/$name.overlay"); fi
        exec "$program" -s instance start --fakeroot "${options[@]}" "$(file "$image")" "$name"
    fi
    exec "$program" -s exec "${options[@]}" "$(file "$image")" "$@" ;;
exec) name=$1; shift; exec "$program" -s exec "instance://$name" "$@" ;;
rm)
    "$program" -s instance stop "${@: -1}"
    # Some of its folders cannot be read, nor by who made them.
    find "$at/${@: -1}.overlay" -type d ! -perm -700 -exec chmod u+rwx {} \; 2>/dev/null; rm -rf "$at/${@: -1}.overlay" ;;
esac
