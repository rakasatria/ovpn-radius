//go:build !linux && !darwin

package preflight

func detectProcessLimitNPROC() (soft, hard uint64, unlimited, supported bool) {
	return 0, 0, false, false
}
