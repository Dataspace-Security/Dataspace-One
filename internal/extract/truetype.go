package extract

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// PRD 37: a policy may match on what a file really is, not on what its name
// says. Disguised (DLP-7) already reads the first bytes so a renamed file is
// still scanned; TrueType names the type those bytes show, and
// ExtensionMismatch says whether the name claims something else -- the
// "disguised file" a policy can block outright.
//
// The vocabulary is closed (TrueTypes) so that a policy, the console and the
// incident all speak the same words. A type this file does not recognise is
// "", never a guess: a rule on true_type does not match a file whose type is
// unknown, the same fail-open stance the rest of the evaluator takes.

// TrueTypes is every value TrueType can return, in the order the console
// offers them.
var TrueTypes = []string{
	"pdf", "docx", "xlsx", "pptx", "odf", "zip", "jar", "apk",
	"doc", "xls", "ppt", "msi", "ole",
	"exe", "dll", "elf", "macho", "script",
	"png", "jpg", "gif", "bmp", "tif", "webp",
	"gzip", "7z", "rar", "bzip2", "xz", "tar",
	"sqlite", "mp3", "mp4", "text",
}

// KnownTrueType reports whether t is in TrueTypes.
func KnownTrueType(t string) bool {
	for _, k := range TrueTypes {
		if k == t {
			return true
		}
	}
	return false
}

var (
	gzipMagic  = []byte{0x1F, 0x8B}
	sevenZip   = []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}
	rarMagic   = []byte("Rar!\x1A\x07")
	bzipMagic  = []byte("BZh")
	xzMagic    = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}
	elfMagic   = []byte{0x7F, 'E', 'L', 'F'}
	sqliteHead = []byte("SQLite format 3\x00")
	id3Magic   = []byte("ID3")
	zipEmpty   = []byte("PK\x05\x06")
)

// TrueType names the type data's bytes show, or "" when they show none this
// package knows. data is the start of the file -- the more of it, the better
// an Office document is told from a plain ZIP, because the part names that
// tell them apart sit in the local headers that follow the first one.
func TrueType(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	switch {
	case bytes.HasPrefix(data, pdfMagic):
		return "pdf"
	case bytes.HasPrefix(data, zipMagic), bytes.HasPrefix(data, zipEmpty):
		return zipKind(data)
	case bytes.HasPrefix(data, oleMagic):
		return oleKind(data)
	case bytes.HasPrefix(data, []byte("MZ")):
		return peKind(data)
	case bytes.HasPrefix(data, elfMagic):
		return "elf"
	case machO(data):
		return "macho"
	case bytes.HasPrefix(data, gzipMagic):
		return "gzip"
	case bytes.HasPrefix(data, sevenZip):
		return "7z"
	case bytes.HasPrefix(data, rarMagic):
		return "rar"
	case bytes.HasPrefix(data, bzipMagic) && len(data) > 3 && data[3] >= '1' && data[3] <= '9':
		return "bzip2"
	case bytes.HasPrefix(data, xzMagic):
		return "xz"
	case bytes.HasPrefix(data, sqliteHead):
		return "sqlite"
	case bytes.HasPrefix(data, id3Magic):
		return "mp3"
	case len(data) >= 12 && string(data[4:8]) == "ftyp":
		return "mp4"
	case len(data) >= 262 && string(data[257:262]) == "ustar":
		return "tar"
	}
	if ext, ok := ImageKind(data); ok {
		// "BM" is a weak magic: a text file can start with it. A bitmap's
		// header is binary right after.
		if ext != ".bmp" || !looksLikeText(data[:min(len(data), 4096)]) {
			return strings.TrimPrefix(ext, ".")
		}
	}
	if bytes.HasPrefix(data, []byte("#!")) {
		return "script"
	}
	if looksLikeText(data[:min(len(data), 4096)]) {
		return "text"
	}
	return ""
}

// zipKind tells an Office or OpenDocument file, a Java archive and an Android
// package from a plain ZIP by the member names in its local headers, which
// are stored uncompressed and so readable from a prefix of the file.
func zipKind(data []byte) string {
	switch {
	case bytes.Contains(data, []byte("word/")):
		return "docx"
	case bytes.Contains(data, []byte("xl/")):
		return "xlsx"
	case bytes.Contains(data, []byte("ppt/")):
		return "pptx"
	case bytes.Contains(data, []byte("mimetypeapplication/vnd.oasis.opendocument")):
		return "odf"
	case bytes.Contains(data, []byte("AndroidManifest.xml")):
		return "apk"
	case bytes.Contains(data, []byte("META-INF/MANIFEST.MF")):
		return "jar"
	}
	return "zip"
}

// oleKind tells the legacy Office formats and an installer apart by the
// stream names in the compound file's directory, which are UTF-16. Encrypted
// modern Office files are OLE too; they are reported by the format they
// claim to be, since that is what the person sees.
func oleKind(data []byte) string {
	switch {
	case bytes.Contains(data, utf16le("WordDocument")):
		return "doc"
	case bytes.Contains(data, utf16le("Workbook")), bytes.Contains(data, utf16le("Book")):
		return "xls"
	case bytes.Contains(data, utf16le("PowerPoint Document")):
		return "ppt"
	case bytes.Contains(data, encPackage):
		// A password-protected .docx/.xlsx/.pptx: which one is inside the
		// encrypted stream, so only "an Office document" can be said.
		return "ole"
	}
	// An MSI's stream names are encoded, so it is recognised by its class id
	// in the root entry, written as the bytes of {000C1084-0000-0000-C000-
	// 000000000046}.
	if bytes.Contains(data, []byte{0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}) {
		return "msi"
	}
	return "ole"
}

// peKind reads the PE header the MZ stub points to: a DLL sets
// IMAGE_FILE_DLL in the file characteristics. A stub with no PE header (a
// DOS program, or a file merely starting "MZ") is still reported as exe only
// when the header is there; otherwise the bytes say nothing certain.
func peKind(data []byte) string {
	if len(data) < 0x40 {
		return ""
	}
	off := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	if off <= 0 || off+24 > len(data) || !bytes.Equal(data[off:off+4], []byte("PE\x00\x00")) {
		return ""
	}
	characteristics := binary.LittleEndian.Uint16(data[off+22 : off+24])
	if characteristics&0x2000 != 0 {
		return "dll"
	}
	return "exe"
}

func machO(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	switch binary.BigEndian.Uint32(data[:4]) {
	case 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE:
		return true
	case 0xCAFEBABE:
		// A universal binary -- or a Java class file, which shares the
		// magic. A class file's next word is its version (45 and up); a fat
		// header's is the architecture count, a handful at most.
		return len(data) >= 8 && binary.BigEndian.Uint32(data[4:8]) < 20
	}
	return false
}

// extensionTypes is, for each extension a person would recognise, the true
// types a genuine file of that name can have. Several are deliberately
// generous: an .xls is sometimes an HTML table or a CSV that Excel opens
// happily, and calling that "disguised" would flag ordinary work.
var extensionTypes = map[string][]string{
	".pdf":  {"pdf"},
	".docx": {"docx"}, ".docm": {"docx"}, ".dotx": {"docx"},
	".xlsx": {"xlsx"}, ".xlsm": {"xlsx"}, ".xltx": {"xlsx"},
	".pptx": {"pptx"}, ".pptm": {"pptx"},
	".odt": {"odf"}, ".ods": {"odf"}, ".odp": {"odf"},
	".doc": {"doc", "ole", "text"}, ".xls": {"xls", "ole", "text"}, ".ppt": {"ppt", "ole"},
	".msi": {"msi", "ole"},
	".zip": {"zip", "docx", "xlsx", "pptx", "odf", "jar", "apk"},
	".jar": {"jar", "zip"}, ".apk": {"apk", "zip"},
	".exe": {"exe"}, ".dll": {"dll", "exe"}, ".sys": {"dll", "exe"}, ".scr": {"exe"},
	".png": {"png"}, ".jpg": {"jpg"}, ".jpeg": {"jpg"}, ".gif": {"gif"}, ".bmp": {"bmp"},
	".tif": {"tif"}, ".tiff": {"tif"}, ".webp": {"webp"},
	".gz": {"gzip"}, ".tgz": {"gzip"}, ".7z": {"7z"}, ".rar": {"rar"}, ".bz2": {"bzip2"},
	".xz": {"xz"}, ".tar": {"tar"},
	".mp3": {"mp3"}, ".mp4": {"mp4"}, ".m4a": {"mp4"}, ".mov": {"mp4"},
	".db": {"sqlite"}, ".sqlite": {"sqlite"},
	".txt": {"text"}, ".csv": {"text"}, ".tsv": {"text"}, ".json": {"text"}, ".xml": {"text"},
	".md": {"text"}, ".log": {"text"}, ".html": {"text"}, ".htm": {"text"},
	".sh": {"script", "text"}, ".py": {"script", "text"}, ".ps1": {"text"},
}

// ExtensionMismatch reports whether a file named with ext holds content of a
// different type: the "disguised file" condition. False when either side is
// unknown -- an extension this table does not list makes no claim, and an
// unrecognised content type proves nothing -- so a rule on disguised files
// never fires on a guess.
func ExtensionMismatch(ext, trueType string) bool {
	if trueType == "" {
		return false
	}
	want, ok := extensionTypes[strings.ToLower(ext)]
	if !ok {
		return false
	}
	for _, t := range want {
		if t == trueType {
			return false
		}
	}
	return true
}

// ExtensionKnown reports whether ExtensionMismatch can say anything about a
// file with this extension.
func ExtensionKnown(ext string) bool {
	_, ok := extensionTypes[strings.ToLower(ext)]
	return ok
}
