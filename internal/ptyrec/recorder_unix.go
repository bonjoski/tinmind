//go:build unix

package ptyrec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bonjoski/tinmind/pkg/trace"
	"github.com/creack/pty"
	"golang.org/x/term"
)

// Options configures a single PTY recording session.
type Options struct {
	TraceDir       string
	TraceID        string
	Format         string // "zstd" or "jsonl"
	RingBytes      int    // Defaults to 16 MiB
	WorkDir        string
	ExtraSecrets   []string
	BlockedEnvKeys []string
	Stdin          io.Reader
	Stdout         io.Writer
	RecordStdin    bool // Disabled by default to avoid recording password prompts unnecessarily
}

// Result returns the recorded trace summary and child exit status.
type Result struct {
	Summary  trace.Summary
	ExitCode int
}

// Record launches args inside a Unix PTY, forwards terminal I/O and SIGWINCH transparently,
// restores host termios cleanly on exit, and streams redacted Event Envelope v1 frames
// through a non-blocking 16 MiB ring buffer to disk.
func Record(ctx context.Context, args []string, opts Options) (*Result, error) {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return nil, errors.New("command is required after '--'")
	}

	cwd := resolveWorkDir(opts.WorkDir)
	repoName := detectRepoName(cwd)
	filteredEnv, blockedSecrets := filterBlockedEnv(os.Environ(), opts.BlockedEnvKeys)
	extraSecrets := append([]string(nil), opts.ExtraSecrets...)
	extraSecrets = append(extraSecrets, blockedSecrets...)

	tw, err := trace.NewWriter(trace.WriterOptions{
		TraceDir:     opts.TraceDir,
		TraceID:      opts.TraceID,
		Format:       opts.Format,
		ExtraSecrets: extraSecrets,
	})
	if err != nil {
		return nil, err
	}

	ring := NewRingBuffer(opts.RingBytes)
	waitFlusher := startRingFlusher(ring, tw)

	cmdStr := formatCommand(args)
	startTime := time.Now().UTC()
	ring.Push(trace.Event{
		TS:      startTime,
		Type:    trace.TypeSessionStart,
		Command: cmdStr,
		Cwd:     cwd,
		Repo:    repoName,
	})

	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = cwd
	cmd.Env = append(filteredEnv, "TINMIND_SESSION_ID="+tw.TraceID())
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second

	// Start child in a new PTY + session (Setsid + Setctty isolates child PGID).
	ptmx, err := pty.Start(cmd)
	if err != nil {
		ring.Close()
		_ = waitFlusher()
		_, _, _ = tw.Close()
		return nil, fmt.Errorf("start pty for %q: %w", args[0], err)
	}
	defer func() { _ = ptmx.Close() }()

	stdinFile := resolveStdinFile(opts.Stdin)
	restoreTTY, stopWinch := setupInteractiveTTY(ptmx, stdinFile, ring)
	defer restoreTTY()
	defer stopWinch()

	var childReaped atomic.Bool
	stopSignals := forwardChildSignals(cmd, ring, &childReaped)
	defer stopSignals()

	forwardPTYStdin(ptmx, opts.Stdin, stdinFile, opts.RecordStdin, ring)

	outWriter := opts.Stdout
	if outWriter == nil {
		outWriter = os.Stdout
	}
	readDone, tailBuf := readPTYOutput(ptmx, outWriter, ring)

	waitErr := cmd.Wait()
	childReaped.Store(true)
	stopSignals()
	stopWinch()
	drainPTYOutput(ptmx, readDone)

	return finalizeRecording(tw, ring, waitFlusher, tailBuf, waitErr, cmdStr, cwd, repoName, startTime)
}

func resolveWorkDir(workDir string) string {
	if strings.TrimSpace(workDir) != "" {
		return workDir
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return cwd
}

func resolveStdinFile(stdin io.Reader) *os.File {
	if stdin == nil {
		return os.Stdin
	}
	if f, ok := stdin.(*os.File); ok {
		return f
	}
	return nil
}

func startRingFlusher(ring *RingBuffer, tw *trace.Writer) func() error {
	var flushErrMu sync.Mutex
	var flushErr error
	var flushWG sync.WaitGroup
	flushWG.Add(1)
	go func() {
		defer flushWG.Done()
		for {
			ev, ok := ring.Pop()
			if !ok {
				return
			}
			if werr := tw.WriteEvent(ev); werr != nil {
				flushErrMu.Lock()
				if flushErr == nil {
					flushErr = werr
				}
				flushErrMu.Unlock()
			}
		}
	}()
	return func() error {
		flushWG.Wait()
		flushErrMu.Lock()
		defer flushErrMu.Unlock()
		return flushErr
	}
}

func setupInteractiveTTY(ptmx, stdinFile *os.File, ring *RingBuffer) (restoreTTY, stopWinch func()) {
	noop := func() {}
	if stdinFile == nil || !term.IsTerminal(int(stdinFile.Fd())) {
		return noop, noop
	}
	fd := int(stdinFile.Fd())
	if cols, rows, szErr := term.GetSize(fd); szErr == nil {
		uCols, uRows := clampTermSize(cols, rows)
		_ = pty.Setsize(ptmx, &pty.Winsize{Cols: uCols, Rows: uRows})
		ring.Push(trace.Event{
			TS:   time.Now().UTC(),
			Type: trace.TypeResize,
			Cols: uCols,
			Rows: uRows,
		})
	}

	restoreTTY = noop
	if oldState, rawErr := term.MakeRaw(fd); rawErr == nil {
		restoreTTY = func() { _ = term.Restore(fd, oldState) }
	}

	winchCh := make(chan os.Signal, 2)
	winchDone := make(chan struct{})
	winchExited := make(chan struct{})
	signal.Notify(winchCh, syscall.SIGWINCH)
	var winchOnce sync.Once
	stopWinch = func() {
		winchOnce.Do(func() {
			signal.Stop(winchCh)
			close(winchDone)
			<-winchExited
		})
	}
	go watchWinch(ptmx, fd, ring, winchCh, winchDone, winchExited)
	return restoreTTY, stopWinch
}

func clampTermSize(cols, rows int) (uint16, uint16) {
	clamp := func(v int) uint16 {
		if v <= 0 {
			return 0
		}
		if v > math.MaxUint16 {
			return math.MaxUint16
		}
		return uint16(v)
	}
	return clamp(cols), clamp(rows)
}

func watchWinch(ptmx *os.File, fd int, ring *RingBuffer, winchCh <-chan os.Signal, winchDone <-chan struct{}, winchExited chan<- struct{}) {
	defer close(winchExited)
	for {
		select {
		case <-winchDone:
			return
		default:
		}
		select {
		case <-winchDone:
			return
		case <-winchCh:
			if cols, rows, err := term.GetSize(fd); err == nil {
				uCols, uRows := clampTermSize(cols, rows)
				_ = pty.Setsize(ptmx, &pty.Winsize{Cols: uCols, Rows: uRows})
				ring.Push(trace.Event{
					TS:   time.Now().UTC(),
					Type: trace.TypeResize,
					Cols: uCols,
					Rows: uRows,
				})
			}
		}
	}
}

func forwardChildSignals(cmd *exec.Cmd, ring *RingBuffer, childReaped *atomic.Bool) func() {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sigStopCh := make(chan struct{})
	sigDone := make(chan struct{})
	var sigStopOnce sync.Once
	stopSignals := func() {
		sigStopOnce.Do(func() {
			signal.Stop(sigCh)
			close(sigStopCh)
			<-sigDone
		})
	}
	go func() {
		defer close(sigDone)
		for {
			select {
			case <-sigStopCh:
				return
			default:
			}
			select {
			case <-sigStopCh:
				return
			case sig := <-sigCh:
				if !childReaped.Load() && cmd.Process != nil && cmd.Process.Pid > 0 {
					if sysSig, ok := sig.(syscall.Signal); ok {
						ring.Push(trace.Event{
							TS:   time.Now().UTC(),
							Type: trace.TypeSignal,
							Data: sysSig.String(),
						})
						_ = syscall.Kill(-cmd.Process.Pid, sysSig)
					}
				}
			}
		}
	}()
	return stopSignals
}

func forwardPTYStdin(ptmx *os.File, stdin io.Reader, stdinFile *os.File, recordStdin bool, ring *RingBuffer) {
	if stdin == nil && (stdinFile == nil || !term.IsTerminal(int(stdinFile.Fd()))) {
		return
	}
	reader := stdin
	if reader == nil {
		reader = stdinFile
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := reader.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				_, _ = ptmx.Write(chunk)
				if recordStdin {
					ring.Push(trace.Event{
						TS:   time.Now().UTC(),
						Type: trace.TypeStdin,
						Data: string(chunk),
					})
				}
			}
			if rerr != nil {
				return
			}
		}
	}()
}

func readPTYOutput(ptmx *os.File, outWriter io.Writer, ring *RingBuffer) (<-chan struct{}, *boundedTail) {
	tailBuf := &boundedTail{max: 32 * 1024}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 32*1024)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				_, _ = outWriter.Write(chunk)
				tailBuf.Append(chunk)
				ring.Push(trace.Event{
					TS:   time.Now().UTC(),
					Type: trace.TypeStdout,
					Data: string(chunk),
				})
			}
			if rerr != nil {
				return
			}
		}
	}()
	return readDone, tailBuf
}

func drainPTYOutput(ptmx *os.File, readDone <-chan struct{}) {
	// Allow the PTY reader goroutine to drain any buffered child output until slave-close EOF/EIO.
	// Only force-close ptmx after a bounded grace period if a detached grandchild holds the slave fd open.
	select {
	case <-readDone:
	case <-time.After(500 * time.Millisecond):
		_ = ptmx.Close()
		<-readDone
	}
	_ = ptmx.Close()
}

func finalizeRecording(
	tw *trace.Writer,
	ring *RingBuffer,
	waitFlusher func() error,
	tailBuf *boundedTail,
	waitErr error,
	cmdStr, cwd, repoName string,
	startTime time.Time,
) (*Result, error) {
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	endTime := time.Now().UTC()
	tailText := tailBuf.String()
	cmdExitEv := trace.Event{
		TS:       endTime,
		Type:     trace.TypeCmdExit,
		Command:  cmdStr,
		ExitCode: &exitCode,
		Cwd:      cwd,
		Repo:     repoName,
	}
	if exitCode != 0 {
		cmdExitEv.Stderr = tailText
	} else {
		cmdExitEv.Stdout = tailText
	}
	ring.Push(cmdExitEv)
	ring.Push(trace.Event{
		TS:            endTime,
		Type:          trace.TypeSessionEnd,
		ExitCode:      &exitCode,
		DroppedChunks: ring.DroppedChunks(),
	})

	ring.Close()
	fErr := waitFlusher()

	shaHex, sizeBytes, closeErr := tw.Close()
	if closeErr != nil {
		return nil, fmt.Errorf("close trace: %w", closeErr)
	}
	if fErr != nil {
		return nil, fmt.Errorf("write trace events: %w", fErr)
	}

	failCount := 0
	if exitCode != 0 {
		failCount = 1
	}
	return &Result{
		ExitCode: exitCode,
		Summary: trace.Summary{
			TraceID:       tw.TraceID(),
			Path:          tw.Path(),
			EventCount:    int(ring.WrittenChunks()),
			FailureCount:  failCount,
			DroppedChunks: ring.DroppedChunks(),
			StartTime:     startTime,
			EndTime:       endTime,
			Duration:      endTime.Sub(startTime),
			ExitCode:      &exitCode,
			Command:       cmdStr,
			SHA512:        shaHex,
			SizeBytes:     sizeBytes,
		},
	}, nil
}

type boundedTail struct {
	buf bytes.Buffer
	max int
}

func (b *boundedTail) Append(p []byte) {
	if b.max <= 0 {
		return
	}
	if len(p) >= b.max {
		b.buf.Reset()
		_, _ = b.buf.Write(p[len(p)-b.max:])
		return
	}
	if b.buf.Len()+len(p) > b.max {
		drop := b.buf.Len() + len(p) - b.max
		b.buf.Next(drop)
	}
	_, _ = b.buf.Write(p)
}

func (b *boundedTail) String() string {
	return b.buf.String()
}

func formatCommand(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t\n\"'") {
			quoted[i] = fmt.Sprintf("%q", a)
		} else {
			quoted[i] = a
		}
	}
	return strings.Join(quoted, " ")
}

func detectRepoName(cwd string) string {
	dir, err := filepath.Abs(cwd)
	if err != nil {
		return ""
	}
	for i := 0; i < 16; i++ {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return filepath.Base(dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}
