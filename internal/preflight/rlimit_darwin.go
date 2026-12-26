//go:build darwin

package preflight

import "syscall"

func detectProcessLimitNPROC() (soft, hard uint64, unlimited, supported bool) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(7 /* RLIMIT_NPROC on macOS */, &rl); err == nil {
		if rl.Cur == ^uint64(0) {
			return 0, 0, true, true
		}
		return rl.Cur, rl.Max, false, true
	}
	return 0, 0, false, false
}
