package storage

// extFileType maps lower-case extensions to their eD2K ENUM type. It classifies a file
// whose publisher sent no type, or one the ENUM does not hold, so that a type filter
// finds it as it finds the same file from a publisher that did.
//
// It joins the tables of the clients that send the filter: MFC g_aED2KFileTypes
// (srchybrid/OtherFunctions.cpp), eMuleQt (src/core/utils/FileTypeNames.cpp) and aMule
// (OtherFunctions.cpp), with archives, CD images and programs all in Pro, which is what
// they search for. Where they disagree eMuleQt wins: m4b is an audiobook, MFC has it as
// Video. emulecollection is left out because the ENUM has no member for it; see
// isCollectionLeaf.
var extFileType = map[string]string{
	// Video
	"3g2": "Video", "3gp": "Video", "3gp2": "Video", "3gpp": "Video", "aaf": "Video",
	"amv": "Video", "asf": "Video", "avchd": "Video", "avi": "Video", "bik": "Video",
	"divx": "Video", "dvr-ms": "Video", "evo": "Video", "f4v": "Video", "fla": "Video",
	"flc": "Video", "fli": "Video", "flic": "Video", "flv": "Video", "h264": "Video",
	"h265": "Video", "hdmov": "Video", "hevc": "Video", "ifo": "Video", "m1v": "Video",
	"m2t": "Video", "m2ts": "Video", "m2v": "Video", "m4v": "Video", "mk3d": "Video",
	"mkv": "Video", "mov": "Video", "movie": "Video", "mp1v": "Video", "mp2v": "Video",
	"mp4": "Video", "mpe": "Video", "mpeg": "Video", "mpg": "Video", "mps": "Video",
	"mpv": "Video", "mpv1": "Video", "mpv2": "Video", "mts": "Video", "mxf": "Video",
	"nsv": "Video", "ogm": "Video", "ogv": "Video", "pva": "Video", "qt": "Video",
	"ram": "Video", "ratdvd": "Video", "rm": "Video", "rmm": "Video", "rmvb": "Video",
	"rv": "Video", "rv9": "Video", "smil": "Video", "smk": "Video", "svi": "Video",
	"swf": "Video", "tp": "Video", "ts": "Video", "vid": "Video", "video": "Video",
	"vivo": "Video", "vob": "Video", "vp6": "Video", "webm": "Video", "wm": "Video",
	"wmv": "Video", "xvid": "Video",
	// Audio
	"669": "Audio", "aa": "Audio", "aac": "Audio", "aax": "Audio", "ac3": "Audio",
	"aif": "Audio", "aifc": "Audio", "aiff": "Audio", "alac": "Audio", "amf": "Audio",
	"amr": "Audio", "ams": "Audio", "ape": "Audio", "au": "Audio", "aud": "Audio",
	"audio": "Audio", "brstm": "Audio", "caf": "Audio", "cda": "Audio", "dbm": "Audio",
	"dff": "Audio", "dmf": "Audio", "dsf": "Audio", "dsm": "Audio", "dts": "Audio",
	"eac3": "Audio", "far": "Audio", "flac": "Audio", "it": "Audio", "la": "Audio",
	"m1a": "Audio", "m2a": "Audio", "m4a": "Audio", "m4b": "Audio", "m4r": "Audio",
	"mdl": "Audio", "med": "Audio", "mid": "Audio", "midi": "Audio", "mka": "Audio",
	"mod": "Audio", "mol": "Audio", "mp1": "Audio", "mp2": "Audio", "mp3": "Audio",
	"mpa": "Audio", "mpc": "Audio", "mpp": "Audio", "mtm": "Audio", "nst": "Audio",
	"oga": "Audio", "ogg": "Audio", "okt": "Audio", "opus": "Audio", "pac": "Audio",
	"psm": "Audio", "ptm": "Audio", "ra": "Audio", "rka": "Audio", "rmi": "Audio",
	"s3m": "Audio", "shn": "Audio", "snd": "Audio", "spx": "Audio", "stm": "Audio",
	"tak": "Audio", "tta": "Audio", "ult": "Audio", "umx": "Audio", "voc": "Audio",
	"vox": "Audio", "wav": "Audio", "weba": "Audio", "wma": "Audio", "wow": "Audio",
	"wv": "Audio", "xm": "Audio",
	// Image
	"apng": "Image", "arw": "Image", "avif": "Image", "bmp": "Image", "cdr": "Image",
	"cr2": "Image", "cr3": "Image", "dcx": "Image", "dds": "Image", "dib": "Image",
	"dng": "Image", "emf": "Image", "eps": "Image", "gif": "Image", "heic": "Image",
	"heif": "Image", "icns": "Image", "ico": "Image", "j2k": "Image", "jfif": "Image",
	"jp2": "Image", "jpe": "Image", "jpeg": "Image", "jpg": "Image", "jps": "Image",
	"jxl": "Image", "mng": "Image", "nef": "Image", "orf": "Image", "pct": "Image",
	"pcx": "Image", "pdd": "Image", "pdn": "Image", "pef": "Image", "pgm": "Image",
	"pic": "Image", "pict": "Image", "png": "Image", "psd": "Image", "psp": "Image",
	"raf": "Image", "rle": "Image", "rw2": "Image", "srw": "Image", "svg": "Image",
	"tga": "Image", "tif": "Image", "tiff": "Image", "wbmp": "Image", "webp": "Image",
	"wmf": "Image", "wmp": "Image", "xbm": "Image", "xcf": "Image", "xif": "Image",
	"xpm": "Image",
	// Pro
	"7z": "Pro", "ace": "Pro", "adf": "Pro", "alz": "Pro", "apk": "Pro", "app": "Pro",
	"appimage": "Pro", "appx": "Pro", "arc": "Pro", "arj": "Pro", "b5t": "Pro", "b6t": "Pro",
	"bat": "Pro", "bin": "Pro", "bwa": "Pro", "bwi": "Pro", "bws": "Pro", "bwt": "Pro",
	"bz2": "Pro", "bzip2": "Pro", "cab": "Pro", "cb7": "Pro", "cba": "Pro", "cbr": "Pro",
	"cbt": "Pro", "cbz": "Pro", "ccd": "Pro", "cdi": "Pro", "chd": "Pro", "cif": "Pro",
	"cmd": "Pro", "com": "Pro", "cpl": "Pro", "cso": "Pro", "cue": "Pro", "daa": "Pro",
	"deb": "Pro", "dll": "Pro", "dmg": "Pro", "exe": "Pro", "flatpak": "Pro", "gz": "Pro",
	"gzip": "Pro", "hqx": "Pro", "hta": "Pro", "img": "Pro", "ipa": "Pro", "iso": "Pro",
	"isz": "Pro", "jar": "Pro", "js": "Pro", "jse": "Pro", "lha": "Pro", "lz": "Pro",
	"lz4": "Pro", "lzh": "Pro", "lzma": "Pro", "mdf": "Pro", "mds": "Pro", "mdx": "Pro",
	"msc": "Pro", "msi": "Pro", "msix": "Pro", "nrg": "Pro", "pak": "Pro", "par": "Pro",
	"par2": "Pro", "pkg": "Pro", "ps1": "Pro", "psd1": "Pro", "psm1": "Pro", "qcow2": "Pro",
	"rar": "Pro", "raw": "Pro", "rpm": "Pro", "scr": "Pro", "sea": "Pro", "sh": "Pro",
	"sit": "Pro", "sitx": "Pro", "snap": "Pro", "sub": "Pro", "tar": "Pro", "tbz": "Pro",
	"tbz2": "Pro", "tgz": "Pro", "tlz": "Pro", "toast": "Pro", "txz": "Pro", "tzst": "Pro",
	"uc2": "Pro", "uif": "Pro", "vbe": "Pro", "vbs": "Pro", "vcd": "Pro", "vdi": "Pro",
	"vhd": "Pro", "vhdx": "Pro", "vmdk": "Pro", "wim": "Pro", "wsf": "Pro", "wsh": "Pro",
	"xapk": "Pro", "xpi": "Pro", "xz": "Pro", "z": "Pro", "zip": "Pro", "zipx": "Pro",
	"zoo": "Pro", "zst": "Pro",
	// Doc
	"ass": "Doc", "azw": "Doc", "azw3": "Doc", "chm": "Doc", "css": "Doc", "csv": "Doc",
	"diz": "Doc", "djv": "Doc", "djvu": "Doc", "doc": "Doc", "docm": "Doc", "docx": "Doc",
	"dot": "Doc", "dotx": "Doc", "epub": "Doc", "fb2": "Doc", "hlp": "Doc", "htm": "Doc",
	"html": "Doc", "idx": "Doc", "json": "Doc", "key": "Doc", "kfx": "Doc", "lit": "Doc",
	"lrc": "Doc", "markdown": "Doc", "md": "Doc", "mht": "Doc", "mhtml": "Doc", "mobi": "Doc",
	"nfo": "Doc", "numbers": "Doc", "odp": "Doc", "ods": "Doc", "odt": "Doc", "otp": "Doc",
	"ots": "Doc", "ott": "Doc", "oxps": "Doc", "pages": "Doc", "pdf": "Doc", "potx": "Doc",
	"pps": "Doc", "ppsx": "Doc", "ppt": "Doc", "pptm": "Doc", "pptx": "Doc", "prc": "Doc",
	"ps": "Doc", "rtf": "Doc", "srt": "Doc", "ssa": "Doc", "stc": "Doc", "sti": "Doc",
	"stw": "Doc", "sup": "Doc", "sxc": "Doc", "sxi": "Doc", "sxw": "Doc", "tex": "Doc",
	"text": "Doc", "txt": "Doc", "vtt": "Doc", "wri": "Doc", "xhtml": "Doc", "xls": "Doc",
	"xlsm": "Doc", "xlsx": "Doc", "xlt": "Doc", "xltx": "Doc", "xml": "Doc", "xps": "Doc",
	"yaml": "Doc", "yml": "Doc",
}

// GetFileType classifies a filename by its extension, "" when it is unknown.
func GetFileType(name string) string {
	ext := Ext(name)
	if ext == "" {
		return ""
	}
	return extFileType[ext]
}
