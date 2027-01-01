# Docker on Linux

With a compatible Dashboard the Agent reads the local Docker socket, follows
container events and sends negotiated Protobuf reports over the existing task stream.
It reconciles every five minutes or polls every 30 seconds during an event outage.
An older Dashboard receives no Docker reports. Hiding the tab does not disable
collection.

Docker is enabled by default. Set `disable_docker: true` in the Agent
configuration to stop discovery, reporting and control. To retain inventory
only, set `disable_docker_control: true`. This also blocks reading Docker Run
and Compose source. The default socket can appear after startup. The Agent
retries with a delay capped at one minute without reconnecting to the Dashboard.
An oversized inventory (over 512 containers or 4 MiB of list data) or report
(over 512 KiB) is reported as incomplete, never as an empty server.

By default the socket is /var/run/docker.sock. NDM_DOCKER_SOCKET can select an
absolute local socket. NDM_DOCKER_PROXY takes precedence and selects a read-only
filtered endpoint. Setting either selected path to an empty value disables access.
A missing proxy never falls back to the engine. This build does not ship a proxy.

## Management

Use a trusted Agent, Docker daemon and Dashboard. Access to the raw Docker socket
can grant host privileges. A read-only bind mount of a socket does not limit
Docker methods. DisableCommandExecute disables Docker control, including Compose
source reads. Only authorized administrators with a protected Agent connection
(verified TLS or literal loopback) can request actions. Editing additionally needs
a direct TLS or local loopback request to the Dashboard.

Start, stop and restart address one Engine ID directly. Editing and deletion
require a confirmed preview. Lifecycle operations work without Compose.
Stops and restarts do not force-kill a slow process.
Deletion requires an exited container and its name and does not remove volumes.
Compose may recreate that container later.

The standalone editor exposes the name, local image, network mode, restart
policy, published ports, environment and short-form mounts. The JSON document
can contain secrets and is limited to 64 KiB. Use absolute bind paths or named
volumes. Changing only the restart policy uses the Engine update API. Other
changes recreate the container and discard writable-layer changes. Back up
first. The Agent refuses unsafe replays such as anonymous volumes or privileged
containers. A replacement for a stopped container stays in the created state.
When switching images, the Agent compares both images' startup defaults.
It refuses an ambiguous change to the command, entrypoint, working directory
or health check instead of turning an inherited default into an override.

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

The form uses the Compose project directory for relative bind paths, including
in override files. Existing paths keep their form until edited. Use the YAML
editor for complex fields or services the form cannot represent.

The preview shows the project, service, affected names and target count.
Confirmation rechecks revisions, atomically replaces the selected file and
runs compose up for the chosen service without pulling, building or starting
dependencies. A positive scale or deploy.replicas in the merged configuration
sets the requested count. Otherwise the existing count is retained, including
stopped replicas, which may start. Only a verified deployment reports added
and removed names. Before saving, the Agent rejects edits that change other
services in the resolved Compose configuration. Edit one service at a time.
Do not run concurrent deployments. Keep independent backups.

A reverted result means recovery was checked. If a response is missing, times
out or is uncertain, inspect the file, containers, health, ports and mounts
before retrying. A partially replaced project may require manual recovery.
Do not delete a retained previous container until the new one is verified.
