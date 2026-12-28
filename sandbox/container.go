// Package sandbox also provides a per-task ephemeral container runtime (P3b step
// 3) that executes the worker's shell commands off the host. The task workdir is
// bind-mounted so the host-side file tools (Read/Write/Edit) and in-container exec
// see the same files; only command execution moves into the container.
//
// Egress containment: the container runs on a per-task bridge network with IP
// masquerade DISABLED, so it has no NAT route to the internet — a raw socket
// cannot escape. Its only outbound path is the per-task scope proxy, reached via
// the proxy environment. (On a Linux same-host deployment the proxy binds to the
// docker bridge gateway and is reached directly; the "container → proxy" leg is
// verified there. The security property that matters — no direct internet — is
// enforced by the network and is verifiable anywhere Docker runs.)
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
)

// DockerPath is the docker binary; overridable in tests.
var DockerPath = "docker"

// dockerCmdTimeout bounds a single docker control command (create/run/rm/inspect).
const dockerCmdTimeout = 60 * time.Second

// ErrDockerUnavailable is returned when the docker daemon cannot be reached.
var ErrDockerUnavailable = errors.New("sandbox: docker is not available")

// defaultForwarderImage is the tiny image used for the egress sidecar; it only
// needs socat. Overridable via Options.ForwarderImage.
const defaultForwarderImage = "alpine/socat"

// forwarderListenPort is the port the sidecar listens on inside the task network;
// the task container's proxy env points here.
const forwarderListenPort = 3128

// Options configures a per-task sandbox container.
type Options struct {
	TaskID  string // task id; used to name the network/container
	Image   string // operator-supplied image (must already be present/pullable)
	HostDir string // absolute host path bind-mounted into the container
	WorkDir string // working directory inside the container (the mount target)
	// ProxyTarget is the host:port the egress sidecar forwards to — the per-task
	// scope proxy's address as reachable from a container (e.g. the docker bridge
	// gateway on Linux, or host.docker.internal:<port> in the Colima dev setup).
	// Empty = no egress sidecar (the container then has NO egress at all).
	ProxyTarget string
	// ForwarderImage overrides the sidecar image (default alpine/socat).
	ForwarderImage string
	MemLimit       string // optional, e.g. "2g"; empty = no limit
	CPUs           string // optional, e.g. "2"; empty = no limit
}

// Sandbox is a running per-task container, its egress sidecar, and their network.
type Sandbox struct {
	TaskID      string
	ContainerID string
	Network     string
	Forwarder   string // sidecar container name; empty when no egress
}

// DockerAvailable reports whether the docker daemon is reachable.
func DockerAvailable(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, dockerCmdTimeout)
	defer cancel()
	return exec.CommandContext(ctx, DockerPath, "info").Run() == nil
}

// sandboxName derives a docker-safe network/container name for a task.
func sandboxName(taskID string) string {
	var b strings.Builder
	b.WriteString("ps-sbx-")
	for _, r := range taskID {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// networkCreateArgs builds the args for the per-task bridge network. It is
// --internal: Docker drops ALL traffic leaving the bridge, so the container has no
// route to the internet, the docker host/gateway's other services, the LAN, or
// external DNS. The only reachable peers are other containers on this same
// network — which is how the per-task egress path is provided (a proxy sidecar on
// this network; see the step-3 wiring). A no-masquerade bridge is NOT used: it
// still leaves the gateway/host and LAN reachable. gateway_mode_ipv4=isolated
// additionally removes the host-side gateway address from the bridge, so the
// container cannot reach host services on the gateway IP either. Requires Docker
// 27.1+, which older engines silently IGNORE — so Start version-gates explicitly
// (serverSupportsGatewayIsolation) and fails closed below it, rather than relying
// on the create call to reject the option.
func networkCreateArgs(name string) []string {
	return []string{
		"network", "create",
		"--driver", "bridge",
		"--internal",
		"-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
		name,
	}
}

// egressNetworkName is the per-task network the sidecar uses to reach the proxy.
func egressNetworkName(name string) string { return name + "-egress" }

// egressNetworkCreateArgs builds a per-task bridge (with NAT) that ONLY the task's
// egress sidecar joins — never the shared default bridge, so no other container
// can reach the sidecar's forwarder port and use it as an open relay.
func egressNetworkCreateArgs(name string) []string {
	return []string{"network", "create", "--driver", "bridge", egressNetworkName(name)}
}

// runArgs builds the `docker run` args for the task container. It is pure so the
// construction (mounts, network, proxy env, no-new-privileges, keep-alive) can be
// asserted without invoking docker.
func runArgs(o Options, network, name, user string, proxyEnv map[string]string) []string {
	args := []string{
		"run", "-d",
		"--name", name,
		"--network", network,
		"--security-opt", "no-new-privileges",
		"--cap-drop", "ALL",
		"--pids-limit", "512", // bound fork bombs / detached processes
		"--user", user, // non-root, matching the host workdir owner (never uid 0)
		"-v", o.HostDir + ":" + o.WorkDir,
		"-w", o.WorkDir,
	}
	if o.MemLimit != "" {
		args = append(args, "--memory", o.MemLimit)
	}
	if o.CPUs != "" {
		args = append(args, "--cpus", o.CPUs)
	}
	for _, k := range sortedKeys(proxyEnv) {
		args = append(args, "-e", k+"="+proxyEnv[k])
	}
	args = append(args, o.Image,
		// Keep the container alive without assuming a specific init; sh exists in
		// any image that can run the agent's shell commands anyway.
		"sh", "-c", "while true; do sleep 3600; done",
	)
	return args
}

// Start creates the per-task network and container. It fails closed: any error
// returns no Sandbox and leaves nothing running (best-effort cleanup on partial
// failure). The image must already be present/pullable by the daemon.
func Start(ctx context.Context, o Options) (*Sandbox, error) {
	if strings.TrimSpace(o.TaskID) == "" || strings.TrimSpace(o.Image) == "" || strings.TrimSpace(o.HostDir) == "" {
		return nil, errors.New("sandbox: TaskID, Image and HostDir are required")
	}
	if o.WorkDir == "" {
		o.WorkDir = "/work"
	}
	if !DockerAvailable(ctx) {
		return nil, ErrDockerUnavailable
	}
	// The egress guarantee depends on gateway_mode_ipv4=isolated, which older
	// engines SILENTLY IGNORE (network create does not error on an unknown -o).
	// Gate explicitly on the server version so the isolation is real, not assumed.
	ver, verErr := dockerServerVersion(ctx)
	if verErr != nil {
		return nil, fmt.Errorf("sandbox: cannot determine docker version (failing closed): %w", verErr)
	}
	if !serverSupportsGatewayIsolation(ver) {
		return nil, fmt.Errorf("sandbox: docker %s is too old for isolated gateway mode (need >= %d.%d); refusing to run without egress isolation", ver, minGwMajor, minGwMinor)
	}
	user, err := hostOwnerUserSpec(o.HostDir)
	if err != nil {
		return nil, err // includes refusal to run as root (uid 0)
	}
	name := sandboxName(o.TaskID)
	fwdName := name + "-fwd"
	// Clear any stale leftovers from a previous run/crash before (re)creating.
	removeSandbox(ctx, name)

	if out, err := runDocker(ctx, networkCreateArgs(name)...); err != nil {
		return nil, fmt.Errorf("sandbox: create network: %w: %s", err, out)
	}
	sb := &Sandbox{TaskID: o.TaskID, Network: name}

	// Egress sidecar: the task network is --internal, so the container's only path
	// out is this forwarder, which bridges the internal network to the scope proxy.
	var proxyEnv map[string]string
	if strings.TrimSpace(o.ProxyTarget) != "" {
		if err := startForwarder(ctx, o, name, fwdName); err != nil {
			removeSandbox(ctx, name)
			return nil, err
		}
		sb.Forwarder = fwdName
		purl := fmt.Sprintf("http://%s:%d", fwdName, forwarderListenPort)
		proxyEnv = map[string]string{
			"HTTP_PROXY": purl, "HTTPS_PROXY": purl, "ALL_PROXY": purl,
			"http_proxy": purl, "https_proxy": purl, "all_proxy": purl,
		}
	}

	out, err := runDocker(ctx, runArgs(o, name, name, user, proxyEnv)...)
	if err != nil {
		removeSandbox(ctx, name)
		return nil, fmt.Errorf("sandbox: run container: %w: %s", err, out)
	}
	sb.ContainerID = strings.TrimSpace(out)
	return sb, nil
}

// startForwarder launches the egress sidecar: a socat forwarder that listens on
// the internal task network and relays TCP to the scope proxy. It is created on
// the default bridge (so it can reach ProxyTarget, e.g. host.docker.internal or
// the docker gateway) and then also attached to the internal task network (so the
// task container can reach it). The task container, on the internal network only,
// can reach nothing but this sidecar.
func startForwarder(ctx context.Context, o Options, taskNet, fwdName string) error {
	image := o.ForwarderImage
	if image == "" {
		image = defaultForwarderImage
	}
	target := o.ProxyTarget
	// The sidecar joins the per-task egress network (NAT, reaches the proxy), never
	// the shared default bridge — so no unrelated container can use it as a relay.
	if out, err := runDocker(ctx, egressNetworkCreateArgs(taskNet)...); err != nil {
		return fmt.Errorf("sandbox: create egress network: %w: %s", err, out)
	}
	// alpine/socat's entrypoint is socat; args are its address pair. Hardened:
	// non-root, read-only rootfs, caps dropped. (Operators should pin
	// ForwarderImage by digest; a hardcoded default digest is arch-brittle.)
	runArgs := []string{
		"run", "-d",
		"--name", fwdName,
		"--network", egressNetworkName(taskNet),
		"--add-host", "host.docker.internal:host-gateway", // reach the host proxy in dev
		"--security-opt", "no-new-privileges",
		"--cap-drop", "ALL",
		"--read-only",
		"--user", "65534:65534", // nobody; socat on port >1024 needs no privilege
		"--pids-limit", "64",
		image,
		fmt.Sprintf("TCP-LISTEN:%d,fork,reuseaddr", forwarderListenPort),
		"TCP:" + target,
	}
	if out, err := runDocker(ctx, runArgs...); err != nil {
		return fmt.Errorf("sandbox: start egress sidecar: %w: %s", err, out)
	}
	// Attach the sidecar to the internal task network so the task container (which
	// has no other route) can reach it by name.
	if out, err := runDocker(ctx, "network", "connect", taskNet, fwdName); err != nil {
		return fmt.Errorf("sandbox: attach egress sidecar to task network: %w: %s", err, out)
	}
	return nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// maxExecOutput caps the combined stdout+stderr Exec buffers in the host process,
// so a command emitting unbounded output cannot exhaust server memory.
const maxExecOutput = 1 << 20 // 1 MiB

// minGwMajor/minGwMinor is the first Docker Engine release supporting
// gateway_mode_ipv4=isolated (Docker 27.1).
const (
	minGwMajor = 27
	minGwMinor = 1
)

// dockerServerVersion returns the daemon's server version string (e.g. "29.8.1").
func dockerServerVersion(ctx context.Context) (string, error) {
	out, err := runDocker(ctx, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(out)
	if v == "" {
		return "", errors.New("empty docker server version")
	}
	return v, nil
}

// serverSupportsGatewayIsolation reports whether ver (major.minor[.patch]) is at
// least the release supporting isolated gateway mode. An unparseable version is
// treated as unsupported (fail closed).
func serverSupportsGatewayIsolation(ver string) bool {
	var major, minor int
	ver = strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if n, err := fmt.Sscanf(ver, "%d.%d", &major, &minor); err != nil || n < 2 {
		if n2, err2 := fmt.Sscanf(ver, "%d", &major); err2 != nil || n2 < 1 {
			return false
		}
		minor = 0
	}
	if major != minGwMajor {
		return major > minGwMajor
	}
	return minor >= minGwMinor
}

// hostOwnerUserSpec returns "uid:gid" of the host directory's owner, so the
// container runs as that unprivileged user against the writable bind mount. It
// refuses uid 0 (never run the sandbox as root).
func hostOwnerUserSpec(hostDir string) (string, error) {
	fi, err := os.Stat(hostDir)
	if err != nil {
		return "", fmt.Errorf("sandbox: stat workdir: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("sandbox: cannot determine workdir owner uid/gid")
	}
	if st.Uid == 0 {
		return "", errors.New("sandbox: refusing to run as root (workdir is owned by uid 0)")
	}
	return fmt.Sprintf("%d:%d", st.Uid, st.Gid), nil
}

// Exec runs one shell command inside the sandbox container and returns combined
// output (capped) and the exit code. A non-zero exit is not a Go error (the
// command ran); err is set only when the exec itself could not be performed. The
// command is wrapped with an in-container `timeout -k 5 <secs>` so the work is
// actually killed inside the container on expiry, not merely detached from the
// docker client.
func (s *Sandbox) Exec(ctx context.Context, command string, timeout time.Duration) (string, int, bool, error) {
	if s == nil || s.ContainerID == "" {
		return "", -1, false, errors.New("sandbox: no container")
	}
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}
	// Give the docker client a little longer than the in-container timeout so the
	// kill happens inside the container rather than by cancelling the client.
	ctx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, DockerPath, "exec", s.ContainerID,
		"timeout", "-k", "5", fmt.Sprintf("%d", secs), "sh", "-c", command)
	buf := &cappedBuffer{max: maxExecOutput}
	cmd.Stdout = buf
	cmd.Stderr = buf
	err := cmd.Run()
	out := buf.String()
	if err == nil {
		return out, 0, buf.truncated, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), buf.truncated, nil
	}
	return out, -1, buf.truncated, err
}

// cappedBuffer keeps at most max bytes and discards the rest, recording that it
// truncated.
type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil // always report full consumption so the command keeps running
}

func (c *cappedBuffer) String() string { return c.buf.String() }

// Close tears down the container and network and marks the sandbox unusable, so a
// later Exec returns a clear "no container" error rather than a docker CLI failure.
// Safe to call more than once.
func (s *Sandbox) Close(ctx context.Context) {
	if s == nil {
		return
	}
	removeSandbox(ctx, sandboxName(s.TaskID))
	s.ContainerID = ""
}

// removeSandbox force-removes the task container, its egress sidecar and both
// networks, ignoring absent-resource errors. Cleanup runs on a context detached
// from the caller's cancellation (with its own timeout) so a cancelled/expired
// Start or Close still tears everything down rather than leaking a live egress
// path. The networks can only be removed once their containers are gone.
func removeSandbox(ctx context.Context, name string) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCmdTimeout)
	defer cancel()
	_, _ = runDocker(cctx, "rm", "-f", name)
	_, _ = runDocker(cctx, "rm", "-f", name+"-fwd")
	_, _ = runDocker(cctx, "network", "rm", name)
	_, _ = runDocker(cctx, "network", "rm", egressNetworkName(name))
}

// ReapOrphans removes any ps-sbx-* containers and networks left by a prior crash
// or restart. Call it once at server startup. Best-effort; errors are ignored.
func ReapOrphans(ctx context.Context) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerCmdTimeout)
	defer cancel()
	if out, err := runDocker(cctx, "ps", "-aq", "--filter", "name=^ps-sbx-"); err == nil {
		for _, id := range strings.Fields(out) {
			_, _ = runDocker(cctx, "rm", "-f", id)
		}
	}
	if out, err := runDocker(cctx, "network", "ls", "--filter", "name=^ps-sbx-", "--format", "{{.Name}}"); err == nil {
		for _, n := range strings.Fields(out) {
			_, _ = runDocker(cctx, "network", "rm", n)
		}
	}
}

// runDocker runs a docker control command with a bounded timeout.
func runDocker(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, DockerPath, args...).CombinedOutput()
	return string(out), err
}
