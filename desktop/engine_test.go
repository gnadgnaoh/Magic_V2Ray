package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestEngineStartImmediateExitNoDeadlock(t *testing.T) {
	origDataDir := dataDir
	origXrayBin := xrayBin
	defer func() {
		dataDir = origDataDir
		xrayBin = origXrayBin
	}()

	tmp := t.TempDir()
	dataDir = tmp
	if err := os.WriteFile(filepath.Join(tmp, "config.v3.json"), []byte(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		xrayBin = "cmd.exe"
	} else {
		p, err := exec.LookPath("false")
		if err != nil {
			p, err = exec.LookPath("sh")
		}
		if err != nil {
			t.Skip("no immediate-exit binary on PATH")
		}
		xrayBin = p
	}

	eng := &engine{state: "stopped"}
	done := make(chan error, 1)
	go func() {
		done <- eng.start()
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected immediate-exit error, got nil")
		}
		if st := eng.status(); st != "crashed" {
			t.Fatalf("expected status 'crashed', got %q", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("engine.start() deadlocked on immediate exit")
	}
}
