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

// Options configures a per-task sandbox container.
type Options struct {
	TaskID   string            // task id; used to name the network/container
	Image    string            // operator-supplied image (must already be present/pullable)
	HostDir  string            // absolute host path bind-mounted into the container
	WorkDir  string            // working directory inside the container (the mount target)
	ProxyEnv map[string]string // HTTP(S)_PROXY etc. pointing at the per-task scope proxy
	MemLimit string            // optional, e.g. "2g"; empty = no limit
	CPUs     string            // optional, e.g. "2"; empty = no limit
}

// Sandbox is a running per-task container plus its dedicated network.
type Sandbox struct {
	TaskID      string
	ContainerID string
	Network     string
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

// runArgs builds the `docker run` args for the task container. It is pure so the
// construction (mounts, network, proxy env, no-new-privileges, keep-alive) can be
// asserted without invoking docker.
func runArgs(o Options, network, name, user string) []string {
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
	// Proxy env in deterministic order is not required for correctness; callers
	// pass a small fixed set. Range is fine.
	for k, v := range o.ProxyEnv {
		args = append(args, "-e", k+"="+v)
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
	// Clear any stale leftovers from a previous run/crash before (re)creating.
	removeSandbox(ctx, name)

	if out, err := runDocker(ctx, networkCreateArgs(name)...); err != nil {
		return nil, fmt.Errorf("sandbox: create network: %w: %s", err, out)
	}
	sb := &Sandbox{TaskID: o.TaskID, Network: name}
	out, err := runDocker(ctx, runArgs(o, name, name, user)...)
	if err != nil {
		removeSandbox(ctx, name)
		return nil, fmt.Errorf("sandbox: run container: %w: %s", err, out)
	}
	sb.ContainerID = strings.TrimSpace(out)
	return sb, nil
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

// removeSandbox force-removes the named container and network, ignoring errors
// (they are absent on a clean slate).
func removeSandbox(ctx context.Context, name string) {
	_, _ = runDocker(ctx, "rm", "-f", name)
	_, _ = runDocker(ctx, "network", "rm", name)
}

// runDocker runs a docker control command with a bounded timeout.
func runDocker(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, DockerPath, args...).CombinedOutput()
	return string(out), err
}
