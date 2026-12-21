//go:build linux

package statecas

import "syscall"

// Linux statfs f_type magic constants for network/FUSE filesystems.
func detectUnsafeFS(st *syscall.Statfs_t) string {
	switch uint64(st.Type) {
	case 0x6969:
		return "nfs"
	case 0xfe534d42, 0xff534d42, 0x517b:
		return "smb/cifs"
	case 0x00c36400:
		return "cephfs"
	case 0x65735546, 0x65735543:
		return "fuse"
	case 0x01021997:
		return "9p"
	default:
		return ""
	}
}
