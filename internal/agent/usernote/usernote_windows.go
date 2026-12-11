//go:build windows

package usernote

import (
	"os"

	"golang.org/x/sys/windows"
)

func create(path string, data []byte, _ os.FileInfo) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// CREATE_NEW fails on any existing name; FILE_FLAG_OPEN_REPARSE_POINT
	// makes a planted symlink or junction count as that name rather than
	// being followed to its target. The note inherits the folder's ACL.
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if err == windows.ERROR_FILE_EXISTS || err == windows.ERROR_ALREADY_EXISTS {
			return &os.PathError{Op: "create", Path: path, Err: os.ErrExist}
		}
		return &os.PathError{Op: "create", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
