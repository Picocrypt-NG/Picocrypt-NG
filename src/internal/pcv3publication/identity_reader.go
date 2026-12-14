package pcv3publication

import (
	"io"
	"math"
	"os"
)

type pinnedFileReader struct {
	*io.SectionReader
	io.Closer
}

// NewPinnedFileReader borrows an open regular file and returns an owned reader
// of the same file from offset zero. The reader survives closing the original.
func NewPinnedFileReader(file *os.File) (io.ReadCloser, error) {
	if file == nil {
		return nil, os.ErrInvalid
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	pinned, err := duplicateIdentityFile(file)
	if err != nil {
		return nil, err
	}
	// Duplicated descriptors can share the original file-position indicator.
	return &pinnedFileReader{SectionReader: io.NewSectionReader(pinned, 0, math.MaxInt64), Closer: pinned}, nil
}
