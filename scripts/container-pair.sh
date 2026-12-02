#!/usr/bin/env bash
# Shared by the guided setup and relaunch. Callers set runtime, container_name
# (the network owner), and management_name.
# shellcheck disable=SC2154

wait_container_ready() {
	local name=$1 probe=$2 deadline=$((SECONDS + ${BRUECKE_RELAUNCH_READY_TIMEOUT:-90}))
	while [ "$SECONDS" -lt "$deadline" ]; do
		if "$runtime" exec "$name" /usr/local/bin/bruecked "$probe" >/dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done

	printf 'container did not become ready: %s\n' "$name" >&2
	"$runtime" logs "$name" >&2 || true
	return 1
}

run_management() {
	local image=$1
	shift
	"$runtime" run -d --name "$management_name" --label io.bruecke.service=management \
		--network "container:$container_name" --volumes-from "$container_name" \
		"$@" "$image" management >/dev/null
}
