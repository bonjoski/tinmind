//go:build unix

package correlate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAdversarial_UnixFIFOModeAndNoFollow(t *testing.T) {
	dir := t.TempDir()

	// 1. Named pipe (FIFO) must fail closed immediately without blocking (O_NONBLOCK + IsRegular).
	fifoPath := filepath.Join(dir, "evil.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := ReadEventStream(fifoPath, MaxStreamBytes); !errors.Is(err, ErrMalformedStream) {
		t.Fatalf("expected ErrMalformedStream on FIFO, got %v", err)
	}

	// 2. Group/world-writable event stream (0666) must fail closed.
	loose := filepath.Join(dir, "world-writable.jsonl")
	if err := os.WriteFile(loose, []byte(`{"session_id":"s1","seq":1,"kind":"pty_output","summary":"ok"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEventStream(loose, MaxStreamBytes); !errors.Is(err, ErrMalformedStream) {
		t.Fatalf("expected ErrMalformedStream on world-writable 0666 stream, got %v", err)
	}
}
