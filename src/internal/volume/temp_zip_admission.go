package volume

import (
	"Picocrypt-NG/internal/diskspace"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"errors"
	"math"
	"path/filepath"
)

// ErrTemporaryZIPDiskAdmission indicates that the archive and its outputs exceed available storage.
var ErrTemporaryZIPDiskAdmission = errors.New("insufficient space for temporary archive and final encrypted output")

// Split keeps the full volume while it copies the current staged part into
// its final file. The peak is at the last or the penultimate publication.
func splitOutputPeak(req *EncryptRequest, size uint64) (uint64, error) {
	unit, err := fileops.ChunkSizeToBytes(req.ChunkSize, req.ChunkUnit)
	if err != nil || unit <= 0 {
		return 0, ErrTemporaryZIPDiskAdmission
	}
	n := uint64(unit)
	var overlap uint64
	if req.ChunkUnit == fileops.SplitUnitTotal {
		// Larger parts come first. The last part normally has floor(size/n)
		// bytes. Allow for the four-byte PCV3 routing prefix on tiny parts.
		overlap = size / n
		if req.PCV3 && n > 1 {
			overlap = max(overlap, 4)
		}
	} else if size < n {
		overlap = size
	} else {
		last := size % n
		overlap = max(last, n-last)
	}
	if size > (math.MaxUint64-overlap)/2 {
		return 0, ErrTemporaryZIPDiskAdmission
	}
	return 2*size + overlap, nil
}

// admitTemporaryZIP bounds the private spool while the complete final output
// (and, for splitting, its chunk set) coexist. Free space is an observation,
// never a reservation: subsequent write, quota and Sync errors stay authoritative.
func admitTemporaryZIP(req *EncryptRequest) (uint64, error) {
	free, e := diskspace.Available(filepath.Dir(req.OutputFile))
	if e != nil {
		return 0, e
	}
	if free <= 0 {
		return 0, ErrTemporaryZIPDiskAdmission
	}
	return admittedTemporaryZIPExtent(req, uint64(free))
}

func admittedTemporaryZIPExtent(req *EncryptRequest, available uint64) (uint64, error) {
	if len(req.Comments) > 99999 {
		return 0, ErrTemporaryZIPDiskAdmission
	}
	if req.releaseStagedCopies != nil {
		if !req.PCV3 || req.Split || req.BorrowedSpool != nil {
			return 0, ErrTemporaryZIPDiskAdmission
		}
		// During preparation only the input copies and encrypted ZIP coexist.
		// Do not count any space as reclaimed until the host has released them.
		return available, nil
	}
	cost := func(plain uint64) (uint64, uint64, error) {
		records := plain / 65536
		if plain%65536 != 0 || records == 0 {
			records++
		}
		if plain > math.MaxInt64 || records > (math.MaxInt64-plain)/16 {
			return 0, 0, ErrTemporaryZIPDiskAdmission
		}
		physical := plain + 16*records
		var final uint64
		var e error
		if req.PCV3 {
			final, e = pcv3ZIPOutputSize(req, plain)
		} else {
			final, e = legacyPreparedCiphertextLength(req, plain)
		}
		if e != nil {
			return 0, 0, e
		}
		if req.Split {
			final, e = splitOutputPeak(req, final)
			if e != nil {
				return 0, 0, e
			}
		} else if !req.PCV3 && req.Deniability {
			if final > math.MaxUint64/2 {
				return 0, 0, ErrTemporaryZIPDiskAdmission
			}
			final *= 2
		}
		if final > math.MaxUint64-physical {
			return 0, 0, ErrTemporaryZIPDiskAdmission
		}
		return physical + final, physical, nil
	}
	minimum, _, e := cost(0)
	if e != nil {
		return 0, e
	}
	if minimum > available {
		return 0, ErrTemporaryZIPDiskAdmission
	}
	low, high := uint64(0), min(available, uint64(math.MaxInt64))
	for low < high {
		mid := low + (high-low)/2 + 1
		used, _, e := cost(mid)
		if e == nil && used <= available {
			low = mid
		} else {
			high = mid - 1
		}
	}
	_, physical, e := cost(low)
	return physical, e
}

func pcv3ZIPOutputSize(req *EncryptRequest, plain uint64) (uint64, error) {
	mode := pcv3operation.WriteModeNormal
	if req.Deniability {
		mode = pcv3operation.WriteModeD1
	}
	return pcv3operation.WriteCiphertextLength(mode, plain, uint32(len(req.Comments)), req.ReedSolomon) //nolint:gosec // Both callers require ZIP admission with a 99999-byte comment bound.
}

func admitStagedArchiveOutput(req *EncryptRequest, prepared *PreparedEncryptInput) error {
	// The sealed spool is on the output filesystem. Its actual compressed
	// length determines the final space requirement, including D1 and RS.
	required, err := pcv3ZIPOutputSize(req, prepared.Length())
	if err != nil {
		return err
	}
	available, err := diskspace.AvailableFile(prepared.File())
	if err != nil {
		return err
	}
	if available <= 0 || uint64(available) < required {
		return ErrTemporaryZIPDiskAdmission
	}
	return nil
}
