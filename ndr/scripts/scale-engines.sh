#!/bin/bash
# Starts or stops an analysis engine. Run on the host by update-watcher.sh when the console asks
# (requests/.scale-requested): the engines have no Docker access of their own.
#   scale-engines.sh up
#   scale-engines.sh down ndr-engine-<n>
set -u
INSTALL_DIR="$(dirname "$(dirname "$(realpath "$0")")")"
CONF="$INSTALL_DIR/config/nginx/nginx.conf"
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }

case "${1:-}" in
up)
    # the first free number; a stopped engine of that number is started again (a compose one keeps its settings)
    N=1; while running "ndr-engine-$N"; do N=$((N+1)); done
    NEW="ndr-engine-$N"
    if docker inspect "$NEW" >/dev/null 2>&1; then
        docker start "$NEW" || exit 1
    else
        # a copy of a running engine: same image, networks, mounts and settings, its own INSTANCE_ID
        SRC=$(docker ps --filter name=ndr-engine --format '{{.Names}}' | head -1)
        [ -n "$SRC" ] || { echo "no running engine to copy" >&2; exit 1; }
        IMAGE=$(docker inspect -f '{{.Config.Image}}' "$SRC")
        mapfile -t NETS < <(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' "$SRC" | grep .)
        mapfile -t BINDS < <(docker inspect -f '{{range .HostConfig.Binds}}{{println .}}{{end}}' "$SRC" | grep .)
        ENVF=$(mktemp)
        docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$SRC" | grep . | sed "s/^INSTANCE_ID=.*/INSTANCE_ID=$N/" > "$ENVF"
        ARGS=(); for b in "${BINDS[@]}"; do ARGS+=(-v "$b"); done
        docker run -d --name "$NEW" --hostname "$NEW" --restart unless-stopped --network "${NETS[0]}" \
            --env-file "$ENVF" "${ARGS[@]}" "$IMAGE"
        RC=$?; rm -f "$ENVF"; [ $RC = 0 ] || exit 1
        for net in "${NETS[@]:1}"; do docker network connect "$net" "$NEW"; done
    fi
    # one partition per engine, so the new one gets work (Kafka never lowers the count)
    COUNT=$(docker ps -q --filter name=ndr-engine | wc -l)
    docker exec kafka1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 \
        --alter --topic ndr-events --partitions "$COUNT" 2>&1 | grep -v "^$" || true
    grep -qF "server $NEW:3000 " "$CONF" || {
        sed -i "/# ENGINES_MARKER/i\\        server $NEW:3000 max_fails=3 fail_timeout=30s resolve;" "$CONF"
        sed -i "/# WS_ENGINES_MARKER/i\\        server $NEW:3000 resolve;" "$CONF"
    }
    docker exec ndr-nginx nginx -s reload
    echo "$NEW started"
    ;;
down)
    NAME="${2:-}"
    [[ "$NAME" =~ ^ndr-engine-[0-9]+$ ]] || { echo "not an engine: $NAME" >&2; exit 1; }
    # out of nginx first, so no request goes to it while it stops
    sed -i "/^ *server $NAME:3000[ ;]/d" "$CONF"
    docker exec ndr-nginx nginx -s reload
    sleep 2
    docker stop "$NAME" && echo "$NAME stopped"
    ;;
*)
    echo "usage: scale-engines.sh up | down ndr-engine-<n>" >&2; exit 1 ;;
esac
