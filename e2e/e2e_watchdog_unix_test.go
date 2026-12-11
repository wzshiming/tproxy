//go:build unix

package e2e

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestE2EWatchdog checks that the rules of a tproxy command that is killed with SIGKILL, which runs none of its code on its way out, are removed all the same by its watchdog.
func TestE2EWatchdog(t *testing.T) {
	requirePrivileges(t)
	cmd, output := startCommand(t)

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	cmd.Wait()
	waitRestored(t)
	if !output.contains("they have been removed", 10*time.Second) {
		t.Fatalf("the watchdog did not say it removed the rules, the output is:\n%s", output)
	}
}

// TestE2EWatchdogStopped checks that the watchdog of a tproxy command that stopped and removed its rules leaves without a word, and that the command waits for it.
func TestE2EWatchdogStopped(t *testing.T) {
	requirePrivileges(t)
	cmd, output := startCommand(t)

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the command exited with %v, the output is:\n%s", err, output)
	}
	requireSystemRestored(t)
	if output.contains("they have been removed", time.Second) {
		t.Fatalf("the watchdog removed the rules of a command that removed them, the output is:\n%s", output)
	}
}

// startCommand builds the tproxy command and starts it, capturing the test destination alone, and returns once its rules are installed. The rules do not outlive the test.
func startCommand(t *testing.T) (*exec.Cmd, *commandOutput) {
	t.Helper()
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goTool); err != nil {
		if goTool, err = exec.LookPath("go"); err != nil {
			t.Skipf("no go command to build tproxy with: %v", err)
		}
	}
	bin := filepath.Join(t.TempDir(), "tproxy")
	if out, err := exec.Command(goTool, "build", "-o", bin, "github.com/wzshiming/tproxy/cmd/tproxy").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	var args []string
	for _, p := range withIPv6Bypass(bypassAllExcept(t, testDestination)) {
		args = append(args, "-bypass", p.String())
	}
	cmd := exec.Command(bin, args...)
	// A pipe of the test's own: the one of StderrPipe is closed once the command exits, and its watchdog may still have something to say.
	stderr, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stderr.Close() })
	cmd.Stderr = w
	err = cmd.Start()
	w.Close()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		waitRestored(t)
	})
	output := &commandOutput{lines: make(chan string, 64)}
	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			output.lines <- scanner.Text()
		}
		close(output.lines)
	}()
	if !output.contains("the traffic is captured", 60*time.Second) {
		t.Fatalf("the command did not capture the traffic, the output is:\n%s", output)
	}
	requireRedirectionInstalled(t)
	return cmd, output
}

// waitRestored waits for the rules to be gone, and fails the test when they are not in time.
func waitRestored(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for len(installedRules(t)) != 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	requireSystemRestored(t)
}

// commandOutput is what a command wrote to stderr, line by line.
type commandOutput struct {
	lines chan string
	seen  []string
}

// contains reports whether a line holds s, waiting for the next lines at most wait.
func (o *commandOutput) contains(s string, wait time.Duration) bool {
	for _, line := range o.seen {
		if strings.Contains(line, s) {
			return true
		}
	}
	timeout := time.After(wait)
	for {
		select {
		case line, ok := <-o.lines:
			if !ok {
				return false
			}
			o.seen = append(o.seen, line)
			if strings.Contains(line, s) {
				return true
			}
		case <-timeout:
			return false
		}
	}
}

func (o *commandOutput) String() string { return strings.Join(o.seen, "\n") }
