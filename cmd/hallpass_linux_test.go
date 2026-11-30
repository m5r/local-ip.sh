//go:build linux

package cmd

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/rs/zerolog"
)

// fakeProc builds a directory laid out like /proc, where each process is a directory whose exe is a symbolic link to its executable; an empty target stands for a process without one, such as a kernel thread.
func fakeProc(t *testing.T, executables map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, executable := range executables {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if executable == "" {
			continue
		}
		if err := os.Symlink(executable, filepath.Join(dir, name, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestProcessesRunningFindsOnlyTheBinary(t *testing.T) {
	const binary = "/.fly/hallpass"
	proc := fakeProc(t, map[string]string{
		"1":                       binary,
		strconv.Itoa(os.Getpid()): binary,
		"100":                     binary,
		"101":                     binary + " (deleted)",
		"102":                     "/local-ip/local-ip.sh",
		"103":                     "",
		"104":                     binary + "d",
		"self":                    binary,
	})
	pids, err := processesRunning(proc, binary)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(pids)
	if want := []int{100, 101}; !slices.Equal(pids, want) {
		t.Errorf("processesRunning found %v, want %v", pids, want)
	}
}

func TestStopHallpassRemovesTheBinaryAndKillsItsProcesses(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "hallpass")
	if err := os.WriteFile(binary, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	proc := fakeProc(t, map[string]string{"100": binary + " (deleted)", "102": "/local-ip/local-ip.sh"})

	var killed []int
	stopHallpass(zerolog.New(io.Discard), proc, binary, func(pid int) error {
		killed = append(killed, pid)
		return nil
	})

	if _, err := os.Stat(binary); !os.IsNotExist(err) {
		t.Errorf("the binary is still there: %v", err)
	}
	if want := []int{100}; !slices.Equal(killed, want) {
		t.Errorf("killed %v, want %v", killed, want)
	}
}
