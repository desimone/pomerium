//go:build unix

package statecas

import (
	"fmt"
	"strings"
	"syscall"
)

// checkLocalFilesystem refuses network/FUSE filesystems that break SQLite WAL
// shared-memory locking (NFS, SMB/CIFS, CephFS, FUSE, 9p, Lustre, GPFS).
func checkLocalFilesystem(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("statecas: statfs %q: %w", dir, err)
	}
	if fsName := detectUnsafeFS(&st); fsName != "" {
		return fmt.Errorf("statecas: SQLite WAL requires a local filesystem; %q is on %s", dir, fsName)
	}
	return nil
}

func fsTypeNameFromBytes(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return strings.ToLower(string(out))
}
