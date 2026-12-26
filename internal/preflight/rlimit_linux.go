//go:build linux

package preflight

import (
	"os"
	"syscall"
)

func detectProcessLimitNPROC() (soft, hard uint64, unlimited, supported bool) {
	if data, err := os.ReadFile("/proc/self/limits"); err == nil {
		if s, h, unlim, ok := ParseProcLimitsNPROC(string(data)); ok {
			return s, h, unlim, true
		}
	}
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(6 /* RLIMIT_NPROC on Linux */, &rl); err == nil {
		if rl.Cur == ^uint64(0) {
			return 0, 0, true, true
		}
		return rl.Cur, rl.Max, false, true
	}
	return 0, 0, false, false
}
