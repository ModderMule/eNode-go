package meta

import (
	"math"
	"math/bits"
)

const (
	hllP = 14
	hllM = 1 << hllP // 16,384 registers = 16 KiB fixed, 0 pointers
)

var hllAlphaM = 0.7213 / (1.0 + 1.079/float64(hllM))

// hllSketch is a 14-bit precision HyperLogLog cardinality estimator (~0.81%
// standard error) occupying 16 KiB with zero GC pointers once allocated.
type hllSketch struct {
	regs *[hllM]uint8
}

func (h *hllSketch) add(key string) {
	if h.regs == nil {
		h.regs = new([hllM]uint8)
	}
	v := hllHash64(key)
	idx := v >> (64 - hllP)
	// Leading zeros in the remaining (64 - hllP) = 50 bits, plus 1.
	rem := v << hllP
	var rho uint8
	if rem == 0 {
		rho = (64 - hllP) + 1
	} else {
		rho = uint8(bits.LeadingZeros64(rem)) + 1
	}
	if rho > h.regs[idx] {
		h.regs[idx] = rho
	}
}

func (h *hllSketch) count() uint64 {
	if h.regs == nil {
		return 0
	}
	var sum float64
	zeros := 0
	for _, r := range h.regs {
		if r == 0 {
			zeros++
		}
		sum += math.Ldexp(1.0, -int(r))
	}
	est := hllAlphaM * float64(hllM) * float64(hllM) / sum
	if est <= 2.5*float64(hllM) && zeros > 0 {
		est = float64(hllM) * math.Log(float64(hllM)/float64(zeros))
	}
	if est < 0 {
		return 0
	}
	return uint64(math.Round(est))
}

func hllHash64(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	// SplitMix64 finalizer so top 14 bits and trailing bits are uniformly distributed.
	h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9
	h = (h ^ (h >> 27)) * 0x94d049bb133111eb
	return h ^ (h >> 31)
}
