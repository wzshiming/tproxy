//go:build unix

package main

import (
	"errors"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/wzshiming/tproxy"
)

// watchdogEnv marks the process the command starts to watch over itself, see startWatchdog.
const watchdogEnv = "TPROXY_WATCHDOG"

// watchdog is the process that removes the rules once the command is gone without removing them: a process that is killed with SIGKILL, or that runs out of memory, runs none of its own code on its way out, and the rules it leaves behind send every connection of the machine to a proxy that is gone. The rules of Windows end with their process, it needs no watchdog.
//
// The watchdog holds the reading end of a pipe whose writing end only the command holds: the system closes it however the command ends, and the watchdog reads the end of the pipe then. The command writes a byte first when it removed the rules itself.
type watchdog struct {
	cmd  *exec.Cmd
	pipe *os.File
}

// isWatchdog reports whether this process is the watchdog of another.
func isWatchdog() bool {
	return os.Getenv(watchdogEnv) == "1"
}

// startWatchdog starts the command again, with the same flags, as the watchdog of this process.
func startWatchdog() (*watchdog, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), watchdogEnv+"=1")
	// The reading end is the descriptor 3 of the watchdog, the writing end is closed on exec and stays with this process alone.
	cmd.ExtraFiles = []*os.File{r}
	cmd.Stderr = os.Stderr
	// A process group of its own keeps the Ctrl-C of the terminal, and a kill of the group of the command, away from it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		w.Close()
		return nil, err
	}
	return &watchdog{cmd: cmd, pipe: w}, nil
}

// stop lets the watchdog go, telling it whether the rules were removed, and waits for it to exit: a run started right after this one must not find it cleaning up.
func (w *watchdog) stop(removed bool) {
	if w == nil {
		return
	}
	if removed {
		_, _ = w.pipe.Write([]byte{1})
	}
	w.pipe.Close()
	_ = w.cmd.Wait()
}

// runWatchdog waits for the command that started this process to end, and removes the rules of cfg if it did not.
func runWatchdog(cfg tproxy.Config) {
	// The signals that end the command must not end its watchdog, a broken stderr either.
	signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	pipe := os.NewFile(3, "watchdog")
	var b [1]byte
	if n, _ := pipe.Read(b[:]); n == 1 {
		return
	}
	switch err := tproxy.Clean(cfg); {
	case errors.Is(err, tproxy.ErrInUse):
		// Another run took over, and removed what this one left behind as it opened.
	case err != nil:
		log.Printf("tproxy stopped without removing its rules, and removing them failed: %v", err)
		log.Printf("run tproxy -clean to remove them")
	default:
		log.Printf("tproxy stopped without removing its rules, they have been removed")
	}
}
