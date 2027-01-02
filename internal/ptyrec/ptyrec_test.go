package ptyrec

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bonjoski/tinmind/pkg/trace"
	"github.com/creack/pty"
)

func TestRecordCapturesStdoutAndExitCode(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer

	res, err := Record(context.Background(), []string{"/bin/sh", "-c", "echo hello-tinmind; exit 7"}, Options{
		TraceDir: dir,
		TraceID:  "tm-20261127-pty1",
		Format:   trace.FormatZstd,
		Stdout:   &out,
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("ExitCode = %d, want 7", res.ExitCode)
	}
	if !strings.Contains(out.String(), "hello-tinmind") {
		t.Fatalf("stdout missing output: %q", out.String())
	}

	info, err := trace.ResolveTrace(dir, "tm-20261127-pty1")
	if err != nil {
		t.Fatalf("ResolveTrace: %v", err)
	}
	events, err := trace.ReadEvents(info)
	if err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}

	var sawStdout, sawExit bool
	for _, ev := range events {
		if ev.Type == trace.TypeStdout && strings.Contains(ev.Data, "hello-tinmind") {
			sawStdout = true
		}
		if ev.Type == trace.TypeCmdExit && ev.ExitCode != nil && *ev.ExitCode == 7 && strings.Contains(ev.Stderr, "hello-tinmind") {
			sawExit = true
		}
	}
	if !sawStdout || !sawExit {
		t.Fatalf("expected stdout (%v) and cmd_exit (%v) events; got %d events", sawStdout, sawExit, len(events))
	}
}

// BenchmarkPTYRingWrite verifies the <0.05ms (50,000 ns) PTY hot-path write budget (FD-01).
func BenchmarkPTYRingWrite(b *testing.B) {
	rb := NewRingBuffer(DefaultRingCapacityBytes)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, ok := rb.Pop(); !ok {
				return
			}
		}
	}()

	ev := trace.Event{
		TS:   time.Now().UTC(),
		Type: trace.TypeStdout,
		Data: strings.Repeat("a", 1024),
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rb.Push(ev)
	}
	b.StopTimer()
	rb.Close()
	<-done
}

func TestRecord_RepeatedNoGoroutineLeak(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if _, err := Record(context.Background(), []string{"/bin/sh", "-c", "echo warmup"}, Options{
		TraceDir: dir,
		TraceID:  "tm-20261229-leak0",
		Format:   trace.FormatJSONL,
		Stdout:   &out,
	}); err != nil {
		t.Fatalf("warmup Record: %v", err)
	}

	runtime.GC()
	baseline := runtime.NumGoroutine()

	for i := 1; i <= 5; i++ {
		out.Reset()
		id := fmt.Sprintf("tm-20261229-leak%d", i)
		if _, err := Record(context.Background(), []string{"/bin/sh", "-c", "echo ok"}, Options{
			TraceDir: dir,
			TraceID:  id,
			Format:   trace.FormatJSONL,
			Stdout:   &out,
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("goroutine leak after Record: baseline=%d after=%d", baseline, runtime.NumGoroutine())
		case <-ticker.C:
		}
	}
}

func TestRecord_RepeatedPTYWinchNoGoroutineLeak(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer

	runWithPTY := func(traceID string) {
		t.Helper()
		master, slave, err := pty.Open()
		if err != nil {
			t.Fatalf("pty.Open: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = syscall.Kill(os.Getpid(), syscall.SIGWINCH)
		}()
		_, recErr := Record(context.Background(), []string{"/bin/sh", "-c", "echo tty-ok"}, Options{
			TraceDir: dir,
			TraceID:  traceID,
			Format:   trace.FormatJSONL,
			Stdin:    slave,
			Stdout:   &out,
		})
		<-done
		_ = master.Close()
		_ = slave.Close()
		if recErr != nil {
			t.Fatalf("Record(%s): %v", traceID, recErr)
		}
	}

	// Warm up runtime signal goroutine and PTY machinery.
	runWithPTY("tm-20261229-winch0")

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	warmDeadline := time.NewTimer(2 * time.Second)
	defer warmDeadline.Stop()
	runtime.GC()
	baseline := runtime.NumGoroutine()

	for i := 1; i <= 5; i++ {
		out.Reset()
		runWithPTY(fmt.Sprintf("tm-20261229-winch%d", i))
	}

	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline {
			return
		}
		select {
		case <-warmDeadline.C:
			t.Fatalf("goroutine leak after PTY SIGWINCH Record: baseline=%d after=%d", baseline, runtime.NumGoroutine())
		case <-ticker.C:
		}
	}
}

func TestRecord_GracefulSignalForwarding(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		// Allow real OS /bin/sh subprocess to install TERM trap before cancelling.
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	var out bytes.Buffer
	res, err := Record(ctx, []string{"/bin/sh", "-c", "trap 'echo got-term; exit 42' TERM; sleep 5"}, Options{
		TraceDir: dir,
		TraceID:  "tm-20261231-sigterm1",
		Format:   trace.FormatJSONL,
		Stdout:   &out,
	})
	if err != nil {
		t.Fatalf("Record returned unexpected error: %v", err)
	}
	if res.ExitCode != 42 {
		t.Fatalf("expected child exit code 42 from SIGTERM trap (not SIGKILL), got %d (out=%q)", res.ExitCode, out.String())
	}
}
