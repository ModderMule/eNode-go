package memguard

import (
	"os"

	"golang.org/x/sys/unix"
)

func cgroupMemoryLimit() int64 {
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		if n := readCgroupV2Limit(string(b), "/sys/fs/cgroup"); n > 0 {
			return n
		}
	}
	return readCgroupLimit(cgroupFiles)
}

func physicalMemory() int64 {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0
	}
	return int64(uint64(info.Totalram) * uint64(info.Unit))
}
