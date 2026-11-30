#!/bin/bash
# Usage: ./stats.sh START STEP COUNT command [args...]
start=$1; step=$2; count=$3
shift 3

echo "Linux program: $*"
echo "Allocation,FIFO,LRU,Clock,LFU"
for ((i = 0; i < count; i++)); do
    n=$((start + i * step))
    row=$n
    for p in fifo lru clock lfu; do
        faults=$(./vmtrace -q -p $p -n $n "$@" 2>/dev/null | grep "Page Allocation" | sed 's/.*Page Faults: \([0-9]*\).*/\1/')
        row="$row,$faults"
    done
    echo "$row"
done