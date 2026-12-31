# Docker on Linux

With a compatible Dashboard the Agent reads the local Docker socket, follows
container events and reports compact JSON changes over the existing task stream.
It reconciles every five minutes or polls every 30 seconds during an event outage.
An older Dashboard receives no Docker reports. Hiding the tab does not disable
collection.

By default the socket is /var/run/docker.sock. NDM_DOCKER_SOCKET can select an
absolute local socket. NDM_DOCKER_PROXY takes precedence and selects a read-only
filtered endpoint. Setting either selected path to an empty value disables access.
A missing proxy never falls back to the engine. This build does not ship a proxy.

## Management

Use a trusted Agent, Docker daemon and Dashboard. Access to the raw Docker socket
can grant host privileges. A read-only bind mount of a socket does not limit
Docker methods. DisableCommandExecute disables Docker control, including Compose
source reads. Only authorized administrators with a protected Agent connection
(verified TLS or literal loopback) can request actions. YAML additionally needs
a direct TLS or local loopback request to the Dashboard.

Start, stop and restart address one Engine ID directly. Editing and deletion
require a confirmed preview. Lifecycle operations work without Compose.
Stops and restarts do not force-kill a slow process.
Deletion requires an exited container and its name and does not remove volumes.
Compose may recreate that container later.

For standalone containers the Engine can change restart policy directly.
Changing a published port recreates the container and discards writable-layer
changes. Back up first. The editor selects an unambiguous existing host port on
the default bridge, retaining grouped addresses, other bindings, explicit named
volumes and bind mounts. Anonymous volumes, ambiguous mappings and configurations
that cannot be replayed safely are refused.

## Compose

The Agent finds the original ordered files and working directory from Engine
labels. Use trusted local projects, authors and dependencies only. The entire
selected YAML, including any secrets, is visible to the administrator. Compose
can resolve references outside the file tree and grant additional host access.
An existing NDM_COMPOSE_ROOT limits selectable files, not what Compose can do.

Use a system Docker Compose plugin and Docker CLI in /usr/bin or /usr/local/bin.
The Agent checks service identity with compose config --hash and reads the
merged service definition with compose config --format json. No plugin means
no source access or application. The editor selects one local UTF-8 .yml or
.yaml input at a time, up to 64 files and 64 KiB per file. File access requires
Linux openat2, trusted ownership and permissions. Links and ambiguous file
lists are refused.

Confirmation rechecks revisions, atomically replaces the selected file and
runs compose up for the chosen service without pulling, building or starting
dependencies. A positive scale or deploy.replicas in the merged configuration
sets the requested count. Otherwise the existing count is retained, including
stopped replicas, which may start. Changes to other services are saved only.
Do not run concurrent deployments. Keep independent backups.

A reverted result means recovery was checked. If a response is missing, times
out or is uncertain, inspect the file, containers, health, ports and mounts
before retrying. A partially replaced project may require manual recovery.
Do not delete a retained previous container until the new one is verified.
