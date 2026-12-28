package server

import "testing"

func TestSandboxSafeMCPTransport(t *testing.T) {
	for _, ok := range []string{"http", "sse"} {
		if !sandboxSafeMCPTransport(ok) {
			t.Errorf("%q should be safe (network to a fixed endpoint)", ok)
		}
	}
	// stdio execs a host process; anything unknown fails closed.
	for _, bad := range []string{"stdio", "", "tcp", "unix", "experiment"} {
		if sandboxSafeMCPTransport(bad) {
			t.Errorf("%q must be excluded for a sandboxed worker", bad)
		}
	}
}

func TestWorkerSandboxedGate(t *testing.T) {
	s := &Server{m: &Manager{sandboxExecOn: true}}
	if !s.workerSandboxed(nil, "worker") {
		t.Error("worker + sandbox_exec on should be sandboxed")
	}
	if s.workerSandboxed(nil, "planner") {
		t.Error("non-worker agents are not sandboxed")
	}
	off := &Server{m: &Manager{sandboxExecOn: false}}
	if off.workerSandboxed(nil, "worker") {
		t.Error("sandbox_exec off → worker not sandboxed")
	}
}
