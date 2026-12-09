package storage

import (
	"bytes"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
)

// Column widths from misc/enode.sql. MySQL counts varchar in characters, so the
// truncation below is by rune.
const (
	maxNameLen   = 255 // sources.name    varchar(255)
	maxExtLen    = 8   // sources.ext     varchar(8)
	maxTitleLen  = 128 // sources.title   varchar(128)
	maxArtistLen = 128 // sources.artist  varchar(128)
	maxAlbumLen  = 128 // sources.album   varchar(128)
	maxCodecLen  = 32  // sources.codec   varchar(32)
)

// enumFileTypes is sources.type: enum('Image','Audio','Video','Pro','Doc',”).
var enumFileTypes = map[string]struct{}{
	"Image": {}, "Audio": {}, "Video": {}, "Pro": {}, "Doc": {}, "": {},
}

// ed2kTypeAliases maps eMule's ED2KFTSTR_* values that are not ENUM members onto
// ones that are (srchybrid/opcodes.h:459-468, src/core/utils/Opcodes.h:516-524).
// Arc and Iso both land in Pro, which is also where GetFileType classifies their
// extensions. EmuleCollection has no reasonable member and is resolved from the
// filename instead.
var ed2kTypeAliases = map[string]string{
	"Arc": "Pro",
	"Iso": "Pro",
}

var canonicalFileTypes = [...]string{"Image", "Audio", "Video", "Pro", "Doc"}

// NormalizeSearchFileType maps a file-type search value onto the type offers are
// stored under. MFC sends Arc and Iso searches as "Pro" already
// (SearchResultsWnd.cpp), but eMuleQt and others send them as they are, which found
// nothing because no stored file carries those types. Canonical enum members are
// also folded case-insensitively so MongoDB and Manticore match MySQL and Memory.
func NormalizeSearchFileType(typ string) string {
	for _, canonical := range canonicalFileTypes {
		if strings.EqualFold(typ, canonical) {
			return canonical
		}
	}
	for alias, mapped := range ed2kTypeAliases {
		if strings.EqualFold(typ, alias) {
			return mapped
		}
	}
	return typ
}

// NormalizeFile clamps client-supplied metadata to what the schema accepts.
//
// Every string here arrives verbatim from a client tag with no validation. Under
// STRICT_TRANS_TABLES (default since MySQL 5.7) an over-length value or a type
// outside the ENUM aborts the whole sources INSERT, so the file is published but
// never becomes searchable. eMule sends "EmuleCollection" for collection files
// routinely, and any filename whose final dot-suffix exceeds 8 characters
// overflows sources.ext.
//
// Truncating rather than rejecting matches what the non-strict MySQL 5.5 the
// original targeted did — but deliberately, and identically across all engines,
// so MongoDB and MySQL cannot disagree about what they stored for one offer.
//
// Strings that are not valid UTF-8 are transcoded first (see toUTF8): a utf8mb4
// column rejects them with error 1366, which fails the whole batch.
func NormalizeFile(file File) File {
	file.Name = truncateRunes(toUTF8(file.Name), maxNameLen)
	file.Title = truncateRunes(toUTF8(file.Title), maxTitleLen)
	file.Artist = truncateRunes(toUTF8(file.Artist), maxArtistLen)
	file.Album = truncateRunes(toUTF8(file.Album), maxAlbumLen)
	file.Codec = truncateRunes(toUTF8(file.Codec), maxCodecLen)
	file.Type = normalizeFileType(file.Type, file.Name)
	return file
}

// NormalizeExt returns an extension that fits sources.ext, or "" when it does
// not. Dropping beats truncating here: a clipped extension would not match an
// "ext = " search term, so it is worse than absent.
func NormalizeExt(name string) string {
	ext := Ext(name)
	if len([]rune(ext)) > maxExtLen {
		return ""
	}
	return ext
}

func Ext(name string) string {
	if name == "" {
		return ""
	}
	ext := filepath.Ext(name)
	if ext == "" {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(ext, "."))
}

// extFileType maps lower-case extensions to their eD2K ENUM type. Built once at
// package init so GetFileType does not allocate four maps per call.
// Video precedes Audio for shared extensions ("ogg", "asf") to preserve prior precedence.
var extFileType = map[string]string{
	// Video
	"3gp": "Video", "aaf": "Video", "asf": "Video", "avchd": "Video", "avi": "Video",
	"fla": "Video", "flv": "Video", "m1v": "Video", "m2v": "Video", "m4v": "Video",
	"mp4": "Video", "mpg": "Video", "mpe": "Video", "mpeg": "Video", "mov": "Video",
	"mkv": "Video", "ogg": "Video", "rm": "Video", "svi": "Video",
	// Audio
	"aiff": "Audio", "au": "Audio", "wav": "Audio", "flac": "Audio", "la": "Audio",
	"pac": "Audio", "m4a": "Audio", "ape": "Audio", "rka": "Audio", "shn": "Audio",
	"tta": "Audio", "wv": "Audio", "wma": "Audio", "brstm": "Audio", "amr": "Audio",
	"mp2": "Audio", "mp3": "Audio", "aac": "Audio", "mpc": "Audio", "ra": "Audio",
	"ots": "Audio", "vox": "Audio", "voc": "Audio", "mid": "Audio", "mod": "Audio",
	"s3m": "Audio", "xm": "Audio", "it": "Audio",
	// Image
	"cr2": "Image", "pdn": "Image", "pgm": "Image", "pict": "Image", "bmp": "Image",
	"png": "Image", "dib": "Image", "djvu": "Image", "gif": "Image", "psd": "Image",
	"pdd": "Image", "icns": "Image", "ico": "Image", "rle": "Image", "tga": "Image",
	"jpeg": "Image", "jpg": "Image", "tiff": "Image", "tif": "Image", "jp2": "Image",
	"jps": "Image", "mng": "Image", "xbm": "Image", "xcf": "Image", "pcx": "Image",
	// Pro
	"7z": "Pro", "ace": "Pro", "arc": "Pro", "arj": "Pro", "bzip2": "Pro",
	"cab": "Pro", "gzip": "Pro", "rar": "Pro", "tar": "Pro", "zip": "Pro",
	"iso": "Pro", "nrg": "Pro", "img": "Pro", "adf": "Pro", "dmg": "Pro",
	"cue": "Pro", "bin": "Pro", "cif": "Pro", "ccd": "Pro", "sub": "Pro",
	"raw": "Pro",
}

func GetFileType(name string) string {
	ext := Ext(name)
	if ext == "" {
		return ""
	}
	return extFileType[ext]
}

func normalizeFileType(typ, name string) string {
	if _, ok := enumFileTypes[typ]; ok {
		return typ
	}
	if mapped, ok := ed2kTypeAliases[typ]; ok {
		return mapped
	}
	// Unrecognised (EmuleCollection, Text, Program, or anything a client invents):
	// fall back to classifying the filename, which can only yield ENUM members.
	return GetFileType(name)
}

// toUTF8 returns s unchanged when it is valid UTF-8 and otherwise decodes it as
// Windows-1252.
//
// eMule only writes OP_OFFERFILES strings as UTF-8 when it supports Unicode itself
// (srchybrid/SharedFileList.cpp, utf8strRaw vs utf8strNone); a client without it
// sends the user's ANSI codepage, and the protocol does not say which one. 1252 is
// the most common, and it never fails: the five bytes it leaves undefined become
// U+FFFD, and names in another codepage (1250 for Polish, say) come out with the
// wrong accented letters but are stored and stay searchable by their ASCII words.
// Lugdunum kept the raw bytes, which a utf8mb4 column cannot.
func toUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	out, err := charmap.Windows1252.NewDecoder().String(s)
	if err != nil {
		return strings.ToValidUTF8(s, "\uFFFD")
	}
	return out
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// offerKey identifies one offered file inside a batch. A struct rather than
// fileMapKey: that packs the hash into a fixed 16-byte buffer, and a batch key
// must never let two different hashes collide, whatever their length.
type offerKey struct {
	hash string
	size uint64
}

// prepareOfferBatch turns one client's offer into what the DB engines write in a
// single multi-row statement.
//
// Each file is normalized exactly as AddFile always did, including the filename
// fallback for an empty type. Duplicates of one (hash, size) are collapsed to the
// last occurrence, which is what a sequence of per-file upserts produced. Leaving
// them in is not safe: MongoDB runs an unordered bulk's upserts concurrently, so
// two upserts of one new key race each other into a duplicate-key error.
//
// The result is sorted by (hash, size). Two clients offering overlapping files
// then take the files/sources index locks in the same order, which is what keeps
// concurrent batches from deadlocking each other the way unordered rows would.
func prepareOfferBatch(files []File) []File {
	index := make(map[offerKey]int, len(files))
	out := make([]File, 0, len(files))
	for _, file := range files {
		file = NormalizeFile(file)
		if file.Type == "" {
			file.Type = GetFileType(file.Name)
		}
		key := offerKey{hash: string(file.Hash), size: file.Size}
		if i, ok := index[key]; ok {
			out[i] = file
			continue
		}
		index[key] = len(out)
		out = append(out, file)
	}
	sort.Slice(out, func(i, j int) bool {
		if c := bytes.Compare(out[i].Hash, out[j].Hash); c != 0 {
			return c < 0
		}
		return out[i].Size < out[j].Size
	})
	return out
}
