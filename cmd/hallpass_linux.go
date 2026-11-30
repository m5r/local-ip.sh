//go:build linux

package cmd

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/rs/zerolog"
)

// hallpassBinary is where Fly.io's init places hallpass, the daemon that serves fly ssh and collects statistics on the machine's network traffic.
const hallpassBinary = "/.fly/hallpass"

// hallpassSweepInterval bounds how long hallpass can run when it starts after a sweep, or while one runs.
const hallpassSweepInterval = time.Minute

// keepHallpassStopped stops hallpass at once and then at every interval until ctx is cancelled. On a DNS server hallpass's statistics on DNS traffic grow until the kernel kills it for lack of memory, and some of those kills take Fly's init, and with it the machine, down. Fly's init gives up on hallpass after one failed start, which removing the binary makes certain.
func keepHallpassStopped(ctx context.Context, logger zerolog.Logger) {
	go func() {
		ticker := time.NewTicker(hallpassSweepInterval)
		defer ticker.Stop()
		for {
			stopHallpass(logger, "/proc", hallpassBinary, killProcess)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// stopHallpass removes binary before it looks for processes under procDir that run it, so that Fly's init cannot start it again after the search. A start already under way when the binary goes can still miss the search; the next sweep stops it.
func stopHallpass(logger zerolog.Logger, procDir, binary string, kill func(pid int) error) {
	switch err := os.Remove(binary); {
	case err == nil:
		logger.Info().Str("path", binary).Msg("Removed hallpass")
	case !errors.Is(err, fs.ErrNotExist):
		logger.Warn().Err(err).Str("path", binary).Msg("Could not remove hallpass")
	}

	pids, err := processesRunning(procDir, binary)
	if err != nil {
		logger.Warn().Err(err).Msg("Could not look for hallpass processes")
		return
	}
	for _, pid := range pids {
		// ESRCH means the process ended between the search and the signal.
		if err := kill(pid); err != nil && !errors.Is(err, syscall.ESRCH) {
			logger.Warn().Err(err).Int("pid", pid).Msg("Could not stop hallpass")
			continue
		}
		logger.Info().Int("pid", pid).Msg("Stopped hallpass")
	}
}

// processesRunning lists the processes under procDir whose executable is binary, including after binary was removed, when the kernel appends " (deleted)" to the path. It never lists process 1, whose end panics the kernel, nor this process.
func processesRunning(procDir, binary string) ([]int, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == 1 || pid == os.Getpid() {
			continue
		}
		// Kernel threads and processes that ended since the directory was read have no executable to read.
		executable, err := os.Readlink(filepath.Join(procDir, entry.Name(), "exe"))
		if err == nil && (executable == binary || executable == binary+" (deleted)") {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

func killProcess(pid int) error {
	return syscall.Kill(pid, syscall.SIGKILL)
}
