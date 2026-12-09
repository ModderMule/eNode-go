package memguard

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// noCgroupLimit is the threshold above which a cgroup v1 limit means "unlimited":
// v1 reports a page-rounded MaxInt64 instead of "max".
const noCgroupLimit = 1 << 62

// cgroupFiles are read as fallback when /proc/self/cgroup does not name a v2 path.
var cgroupFiles = []string{
	"/sys/fs/cgroup/memory.max",
	"/sys/fs/cgroup/memory/memory.limit_in_bytes",
}

// ParseCgroupLimit reads a cgroup memory limit file's content: bytes, or 0 for
// "max", an unlimited v1 value, or anything unreadable.
func ParseCgroupLimit(content string) int64 {
	s := strings.TrimSpace(content)
	if s == "" || s == "max" {
		return 0
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n >= noCgroupLimit {
		return 0
	}
	return n
}

// readCgroupV2Limit parses /proc/self/cgroup content for the unified v2 entry
// ("0::<path>"), walks from that cgroup up to cgroupRoot reading memory.max at
// each ancestor, and returns the tightest (lowest positive) limit found.
func readCgroupV2Limit(procCgroupContent, cgroupRoot string) int64 {
	var rel string
	for _, line := range strings.Split(procCgroupContent, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			rel = strings.TrimSpace(rest)
			break
		}
	}
	if rel == "" {
		return 0
	}
	rel = filepath.Clean("/" + rel)
	var tightest int64
	for cur := rel; ; {
		p := filepath.Join(cgroupRoot, strings.TrimPrefix(cur, "/"), "memory.max")
		if b, err := os.ReadFile(p); err == nil {
			if n := ParseCgroupLimit(string(b)); n > 0 && (tightest == 0 || n < tightest) {
				tightest = n
			}
		}
		if cur == "/" || cur == "." || cur == "" {
			break
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return tightest
}

// readCgroupLimit is the first cgroup limit found among files, 0 when none is set.
func readCgroupLimit(files []string) int64 {
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if n := ParseCgroupLimit(string(b)); n > 0 {
			return n
		}
	}
	return 0
}
