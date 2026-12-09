package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// TestAuditRegressionReadFrameIncrementalAlloc verifies ReadFrame does not
// eagerly allocate the full declared body length (up to 1 MiB) before body
// bytes actually arrive on the wire.
func TestAuditRegressionReadFrameIncrementalAlloc(t *testing.T) {
	var hdr []byte
	hdr = binary.AppendUvarint(hdr, TypeKadRequest<<1)
	hdr = binary.AppendUvarint(hdr, MaxBody) // 1 MiB declared, 0 bytes sent

	var allocated uint64
	res := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			br := NewReader(bytes.NewReader(hdr))
			_, err := ReadFrame(br)
			if !errors.Is(err, ErrShort) {
				b.Fatalf("got err=%v, want ErrShort", err)
			}
		}
	})
	allocated = uint64(res.AllocedBytesPerOp())
	// Before fix: allocates >= 1 MiB (1,048,576 bytes) per 5-byte truncated header.
	// After fix: allocates only a small initial buffer (<= 16 KiB).
	if allocated > 64<<10 {
		t.Fatalf("ReadFrame eagerly allocated %d bytes for a 0-byte truncated 1 MiB frame (want <= 64 KiB)", allocated)
	}
}
