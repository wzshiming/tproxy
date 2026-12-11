//go:build unix

package instance

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// useLockFile has the tests lock a file of their own, the one of the machine belongs to the captures running on it.
func useLockFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tproxy.lock")
	old := paths
	paths = []string{filepath.Join(t.TempDir(), "missing", "tproxy.lock"), path}
	t.Cleanup(func() { paths = old })
	return path
}

// TestAcquire checks that the lock is held once at a time, in one process as in two, and that the holder says who it is.
func TestAcquire(t *testing.T) {
	path := useLockFile(t)

	first, err := Acquire()
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	pid, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if got := strings.TrimSpace(string(pid)); got != strconv.Itoa(os.Getpid()) {
		t.Fatalf("the lock file holds %q, want the process id %d", got, os.Getpid())
	}

	_, err = Acquire()
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("a second Acquire returned %v, want ErrInUse", err)
	}
	if !strings.Contains(err.Error(), strconv.Itoa(os.Getpid())) {
		t.Fatalf("the error %q does not name the holder %d", err, os.Getpid())
	}

	if err := first.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := first.Release(); err != nil {
		t.Fatalf("a second Release: %v", err)
	}
	second, err := Acquire()
	if err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}
	second.Release()
}

// TestAcquireWithoutDirectory checks that a machine without the directory of the lock is not kept from capturing.
func TestAcquireWithoutDirectory(t *testing.T) {
	old := paths
	paths = []string{filepath.Join(t.TempDir(), "missing", "tproxy.lock")}
	t.Cleanup(func() { paths = old })

	first, err := Acquire()
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer first.Release()
	second, err := Acquire()
	if err != nil {
		t.Fatalf("a second Acquire: %v", err)
	}
	second.Release()
}

// TestAcquireRefusesSymlink checks that the lock file is never a link, which another user could point at a file of root.
func TestAcquireRefusesSymlink(t *testing.T) {
	path := useLockFile(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if l, err := Acquire(); err == nil {
		l.Release()
		t.Fatal("Acquire followed a symlink")
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Fatalf("the target of the link holds %q, want it untouched", got)
	}
}

// holderEnv has the test binary hold the lock until its stdin closes, see TestAcquireAcrossProcesses.
const holderEnv = "TPROXY_INSTANCE_TEST_HOLDER"

func TestMain(m *testing.M) {
	if path := os.Getenv(holderEnv); path != "" {
		paths = []string{path}
		l, err := Acquire()
		if err != nil {
			os.Stdout.WriteString("error: " + err.Error() + "\n")
			os.Exit(1)
		}
		os.Stdout.WriteString("held\n")
		io.Copy(io.Discard, os.Stdin)
		l.Release()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestAcquireAcrossProcesses checks that the lock of another process keeps this one out, and that the lock of a process that died is free.
func TestAcquireAcrossProcesses(t *testing.T) {
	path := useLockFile(t)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), holderEnv+"="+path)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "held\n" {
		t.Fatalf("the holder said %q, %v", line, err)
	}

	_, err = Acquire()
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("Acquire returned %v while another process holds the lock, want ErrInUse", err)
	}
	if !strings.Contains(err.Error(), strconv.Itoa(cmd.Process.Pid)) {
		t.Fatalf("the error %q does not name the holder %d", err, cmd.Process.Pid)
	}

	// A holder that is killed gives the lock back all the same.
	cmd.Process.Kill()
	cmd.Wait()
	stdin.Close()
	l, err := Acquire()
	if err != nil {
		t.Fatalf("Acquire after the holder died: %v", err)
	}
	l.Release()
}
