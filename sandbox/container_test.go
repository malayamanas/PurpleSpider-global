package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSandboxName(t *testing.T) {
	cases := map[string]string{
		"7":        "ps-sbx-7",
		"ab-12_x":  "ps-sbx-ab-12_x",
		"a/b c;rm": "ps-sbx-a_b_c_rm", // unsafe chars neutralised
	}
	for in, want := range cases {
		if got := sandboxName(in); got != want {
			t.Errorf("sandboxName(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestNetworkCreateArgsIsInternal(t *testing.T) {
	args := strings.Join(networkCreateArgs("ps-sbx-7"), " ")
	if !strings.Contains(args, "--internal") {
		t.Errorf("network must be --internal (no external egress at all): %s", args)
	}
	if !strings.Contains(args, "com.docker.network.bridge.gateway_mode_ipv4=isolated") {
		t.Errorf("network must isolate the gateway (host unreachable): %s", args)
	}
	if !strings.Contains(args, "--driver bridge") {
		t.Errorf("expected bridge driver: %s", args)
	}
}

func TestRunArgs(t *testing.T) {
	o := Options{
		TaskID: "7", Image: "example/img", HostDir: "/home/u/work", WorkDir: "/work",
		ProxyEnv: map[string]string{"HTTPS_PROXY": "http://gw:3128"},
		MemLimit: "2g", CPUs: "2",
	}
	args := strings.Join(runArgs(o, "ps-sbx-7", "ps-sbx-7", "1000:1000"), " ")
	for _, want := range []string{
		"run -d",
		"--network ps-sbx-7",
		"--security-opt no-new-privileges",
		"--cap-drop ALL",
		"--pids-limit 512",
		"--user 1000:1000",
		"-v /home/u/work:/work",
		"-w /work",
		"--memory 2g",
		"--cpus 2",
		"-e HTTPS_PROXY=http://gw:3128",
		"example/img",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("runArgs missing %q in:\n%s", want, args)
		}
	}
	// The image must precede the keep-alive command, never the other way round.
	if strings.Index(args, "example/img") > strings.Index(args, "while true") {
		t.Errorf("image must come before the keep-alive command: %s", args)
	}
}

func TestServerSupportsGatewayIsolation(t *testing.T) {
	supported := []string{"27.1", "27.1.0", "29.8.1", "28.0.0", "v30.0", "100.0"}
	for _, v := range supported {
		if !serverSupportsGatewayIsolation(v) {
			t.Errorf("version %q should be supported", v)
		}
	}
	unsupported := []string{"27.0", "27.0.3", "26.1.4", "20.10.7", "", "garbage", "1"}
	for _, v := range unsupported {
		if serverSupportsGatewayIsolation(v) {
			t.Errorf("version %q should be unsupported (fail closed)", v)
		}
	}
}

// Integration: requires a reachable docker daemon. Proves the substrate — start,
// mount visibility, exec, the no-direct-internet security property, teardown.
func TestSandboxLifecycleIntegration(t *testing.T) {
	ctx := context.Background()
	if !DockerAvailable(ctx) {
		t.Skip("docker not available")
	}
	// HostDir must be under $HOME for Colima's mount to work; use a dir under the
	// package (which lives under the repo under $HOME).
	hostDir, err := os.MkdirTemp(".", "sbxtest")
	if err != nil {
		t.Fatal(err)
	}
	hostDir, _ = filepath.Abs(hostDir)
	defer os.RemoveAll(hostDir)
	if err := os.WriteFile(filepath.Join(hostDir, "marker.txt"), []byte("hello-sandbox"), 0o644); err != nil {
		t.Fatal(err)
	}

	sb, err := Start(ctx, Options{TaskID: "itest", Image: "alpine", HostDir: hostDir, WorkDir: "/work"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer sb.Close(ctx)

	// The bind mount makes the host file visible in the container.
	out, code, _, err := sb.Exec(ctx, "cat /work/marker.txt", 30*time.Second)
	if err != nil || code != 0 || !strings.Contains(out, "hello-sandbox") {
		t.Errorf("mounted file not visible: out=%q code=%d err=%v", out, code, err)
	}

	// Exit codes propagate.
	if _, code, _, _ := sb.Exec(ctx, "exit 7", 30*time.Second); code != 7 {
		t.Errorf("exit code not propagated: got %d, want 7", code)
	}

	// SECURITY PROPERTY: --internal network — a raw outbound connection must fail.
	out, _, _, err = sb.Exec(ctx, "wget -T 5 -q -O- http://1.1.1.1/ >/dev/null 2>&1; echo rc=$?", 30*time.Second)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.Contains(out, "rc=") || strings.Contains(out, "rc=0") {
		t.Errorf("container reached the internet directly (egress not contained): out=%q", out)
	}

	sb.Close(ctx)
	// After Close the container is gone.
	if _, _, _, err := sb.Exec(ctx, "true", 10*time.Second); err == nil {
		t.Error("exec after Close should fail (container removed)")
	}
}
