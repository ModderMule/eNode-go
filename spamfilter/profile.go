package spamfilter

import (
	"math"
	"math/bits"
)

const (
	// profileMinFiles is how many files a session must have offered before its share
	// is judged at all.
	profileMinFiles = 10
	// baitMinSize and baitMaxSize bound a "small program": eMule's own range for the
	// files spam servers push (srchybrid/SearchList.cpp:1030).
	baitMinSize = 100 << 10
	baitMaxSize = 10 << 20
	// templateSuffixTokens is how many trailing words make a name's template, and
	// templateMaxGroups is the fixed Misra-Gries heavy-hitter slot count. Since
	// isTemplate requires >= 80% of all files to share one suffix, 4 slots
	// (tracking every suffix > 20% of the stream) mathematically guarantees the
	// dominant suffix is retained even after arbitrary decoy prefixes.
	templateSuffixTokens = 3
	templateMaxGroups    = 4
	// firstsSample is how many names of a template group are sampled into the
	// fixed 256-bit linear-counting bitmap to estimate distinct leading words.
	firstsSample = 64
	firstsBits   = 256
)

// Profile is what one session's share looks like so far. It is a fixed-size,
// pointer-free struct (~272 bytes) that allocates no maps or strings per session.
//
// A file offered twice is counted twice. A client re-offers a file once, when its
// download completes, which moves no share across a threshold.
type Profile struct {
	files int
	// bait counts small programs and archives named like a video release.
	bait int
	// templates tracks the dominant trailing-word templates using Misra-Gries
	// heavy-hitter slots.
	templates [templateMaxGroups]templateGroup
}

// templateGroup tracks one candidate trailing-word template in a fixed 64-byte slot.
type templateGroup struct {
	suffix           uint64
	minSize, maxSize uint64
	// balance is the Misra-Gries counter (decremented when all slots are occupied
	// by other suffixes); count is the total observations matched while this
	// suffix occupied the slot.
	balance uint32
	count   uint32
	// firstBits is a 256-bit linear-counting sketch of distinct leading-word
	// hashes across the first firstsSample names seen in this slot.
	firstBits [firstsBits / 64]uint64
}

// Add counts one offered file.
func (p *Profile) Add(r Record) {
	p.files++
	tokens := nameTokens(r.Name)
	if kindOfName(r.Name) == kindProgram && r.Size > baitMinSize && r.Size < baitMaxSize && hasVideoReleaseWord(tokens) {
		p.bait++
	}
	// A template needs a word in front of it that can vary.
	if len(tokens) <= templateSuffixTokens {
		return
	}
	suffix := hashSuffix(tokens[len(tokens)-templateSuffixTokens:])
	firstHash := mix64(fnv1a64String(tokens[0]))

	// Pass 1: update an existing slot carrying this suffix.
	for i := range p.templates {
		g := &p.templates[i]
		if g.count > 0 && g.suffix == suffix {
			g.balance++
			g.count++
			g.minSize, g.maxSize = min(g.minSize, r.Size), max(g.maxSize, r.Size)
			g.addFirst(firstHash)
			return
		}
	}
	// Pass 2: claim an empty or zero-balance slot.
	for i := range p.templates {
		g := &p.templates[i]
		if g.balance == 0 {
			*g = templateGroup{
				suffix:  suffix,
				minSize: r.Size,
				maxSize: r.Size,
				balance: 1,
				count:   1,
			}
			g.addFirst(firstHash)
			return
		}
	}
	// Pass 3: Misra-Gries decrement across all active slots.
	for i := range p.templates {
		p.templates[i].balance--
	}
}

// Files is how many files the session has offered.
func (p *Profile) Files() int { return p.files }

// activeGroups returns how many slots currently hold a candidate template.
func (p *Profile) activeGroups() int {
	n := 0
	for i := range p.templates {
		if p.templates[i].count > 0 {
			n++
		}
	}
	return n
}

// Reasons judges the share. Nil below profileMinFiles files and for an ordinary share.
func (p *Profile) Reasons() []ReasonPoints {
	if p.files < profileMinFiles {
		return nil
	}
	var out []ReasonPoints
	// Half the share is small programs passed off as video releases.
	if p.bait*2 >= p.files {
		out = append(out, ReasonPoints{Reason: ReasonPublisherBait, Points: pointsPublisher})
	}
	for i := range p.templates {
		g := &p.templates[i]
		if g.count > 0 && g.isTemplate(p.files) {
			out = append(out, ReasonPoints{Reason: ReasonPublisherTemplate, Points: pointsPublisher})
			break
		}
	}
	return out
}

// isTemplate reports whether the group is one name with the leading words swapped:
// most of the share ends in the same words, starts differently every time, and is the
// same size within a tenth. Episodes of a series end alike too, but start alike as
// well; releases of one group end alike, but differ in size. "Starts differently" is
// judged on the group's first firstsSample names.
func (g *templateGroup) isTemplate(files int) bool {
	c := int(g.count)
	return c*10 >= files*8 &&
		g.distinctFirsts()*10 >= min(c, firstsSample)*8 &&
		g.maxSize <= g.minSize+g.minSize/10
}

func hasVideoReleaseWord(tokens []string) bool {
	for _, t := range tokens {
		if _, ok := videoReleaseWords[t]; ok {
			return true
		}
	}
	return false
}

// addFirst records a mixed hash of the first word into the 256-bit sketch while
// the sample window is open.
func (g *templateGroup) addFirst(h uint64) {
	if g.count > firstsSample {
		return
	}
	bit := h & (firstsBits - 1)
	g.firstBits[bit>>6] |= 1 << (bit & 63)
}

// distinctFirsts estimates the distinct leading words from the linear-counting
// bitmap, clamped to [setBits, min(count, firstsSample)].
func (g *templateGroup) distinctFirsts() int {
	set := 0
	for _, w := range g.firstBits {
		set += bits.OnesCount64(w)
	}
	if set == 0 {
		return 0
	}
	capN := min(int(g.count), firstsSample)
	if set >= firstsBits {
		return capN
	}
	est := int(math.Round(-float64(firstsBits) * math.Log(1.0-float64(set)/float64(firstsBits))))
	if est < set {
		est = set
	}
	if est > capN {
		est = capN
	}
	return est
}

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

func hashSuffix(tokens []string) uint64 {
	h := uint64(fnvOffset64)
	for i, tok := range tokens {
		if i > 0 {
			h ^= 0
			h *= fnvPrime64
		}
		for j := 0; j < len(tok); j++ {
			h ^= uint64(tok[j])
			h *= fnvPrime64
		}
	}
	return mix64(h)
}

func fnv1a64String(s string) uint64 {
	h := uint64(fnvOffset64)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime64
	}
	return h
}

// mix64 is SplitMix64's finalizer so sequential words like "word0", "word1"
// distribute uniformly across the 256-bit sketch.
func mix64(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}
