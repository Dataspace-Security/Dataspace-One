//go:build windows

package appcontrol

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileBasicInfo is FILE_BASIC_INFO.
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// fileKey keys by volume serial and file index, with the last write and
// change times. NTFS lets a file's writer set ChangeTime as well as
// LastWriteTime, so this is weaker than the Unix key; it still ties the
// cache to the file object rather than to whatever now has its name.
func fileKey(f *os.File) (FileKey, bool) {
	h := windows.Handle(f.Fd())
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return FileKey{}, false
	}
	var bi fileBasicInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))); err != nil {
		return FileKey{}, false // no change time: do not cache
	}
	return FileKey{
		Dev:   uint64(fi.VolumeSerialNumber),
		Ino:   uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow),
		Ctime: bi.ChangeTime, Mtime: bi.LastWriteTime,
		Size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow),
	}, true
}
