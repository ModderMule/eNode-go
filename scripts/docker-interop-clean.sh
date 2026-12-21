#!/bin/sh
# Stops and removes every container and network the interop suite (tests/interop) and its
# membench (tests/interop/membench/run.sh) left behind, plus the manual `lug` container
# from lugdunum-eserver/README.md. Images are kept; pass --images to remove them too.
#
# Containers are found by the org.enode.interop label, by attachment to an enode-interop-*
# or lugmem-net network (runs from before the label existed), and by image.
set -u

IMAGES="enode-interop lugdunum-interop lugdunum lugmem-eserver lugmem-loader"

ids=$(docker ps -aq --filter label=org.enode.interop)
for img in $IMAGES; do
    ids="$ids $(docker ps -aq --filter ancestor="$img" 2>/dev/null)"
    for tag in $(docker images --format '{{.Tag}}' "$img" 2>/dev/null); do
        ids="$ids $(docker ps -aq --filter ancestor="$img:$tag")"
    done
done
nets=$( (docker network ls -q --filter label=org.enode.interop
         docker network ls --format '{{.ID}} {{.Name}}' | awk '$2 ~ /^enode-interop-/ || $2 == "lugmem-net" {print $1}') | sort -u)
for n in $nets; do
    ids="$ids $(docker network inspect -f '{{range $id, $_ := .Containers}}{{$id}} {{end}}' "$n" 2>/dev/null)"
done
ids=$(echo $ids | tr ' ' '\n' | grep -v '^$' | sort -u)

if [ -n "$ids" ]; then
    echo "removing containers:"
    docker ps -a --format '  {{.ID}} {{.Names}} ({{.Image}}, {{.Status}})' $(printf -- '--filter id=%s ' $ids)
    # rm -f sends SIGKILL straight away: no 10 s wait on a PID 1 that ignores SIGTERM.
    docker rm -f $ids >/dev/null
else
    echo "no interop containers"
fi

if [ -n "$nets" ]; then
    echo "removing networks:"
    for n in $nets; do
        docker network rm "$n" >/dev/null && echo "  $n"
    done
fi

if [ "${1:-}" = "--images" ]; then
    for img in $IMAGES; do
        refs=$(docker images --format '{{.Repository}}:{{.Tag}}' "$img")
        [ -n "$refs" ] && docker rmi $refs
    done
fi
