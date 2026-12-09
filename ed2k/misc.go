package ed2k

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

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

func Hex(n int64, length int) string {
	s := strconv.FormatInt(n, 16)
	for len(s) < length {
		s = "0" + s
	}
	return s
}

// IPv4ToInt32LE parses a dotted IPv4 address into eD2K's little-endian uint32. Each
// part is a decimal byte; leading zeros are allowed. It runs for every
// OP_SERVERIDENT, so it walks the string instead of splitting it.
func IPv4ToInt32LE(ipv4 string) (uint32, error) {
	var out uint32
	rest := ipv4
	for i := range 4 {
		part, tail, found := strings.Cut(rest, ".")
		if found == (i == 3) {
			return 0, fmt.Errorf("invalid ipv4: %q", ipv4)
		}
		v, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return 0, fmt.Errorf("invalid ipv4: %q", ipv4)
		}
		out |= uint32(v) << (8 * i)
		rest = tail
	}
	return out, nil
}

var ed2kExtFileType = map[string]string{
	// Video (precedence over audio for asf/ogg matches original lookup order)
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
	"cue": "Pro", "bin": "Pro", "cif": "Pro", "ccd": "Pro", "sub": "Pro", "raw": "Pro",
}

func GetFileType(name string) string {
	ext := Ext(name)
	if ext == "" {
		return ""
	}
	return ed2kExtFileType[ext]
}

func IsProtocol(protocol uint8) bool {
	return protocol == PrED2K || protocol == PrEMule || protocol == PrZlib
}

func Box(text string) string {
	l := len(text) + 2
	line := "+" + strings.Repeat("-", l) + "+"
	return line + "\n| " + text + " |\n" + line
}

func UnixTimestamp() int64 {
	return time.Now().Unix()
}
