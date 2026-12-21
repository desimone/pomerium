//go:build darwin

package statecas

import (
	"strings"
	"syscall"
)

func detectUnsafeFS(st *syscall.Statfs_t) string {
	name := fsTypeNameFromBytes(st.Fstypename[:])
	for _, bad := range []string{"nfs", "smbfs", "cifs", "afpfs", "webdav", "fuse", "macfuse", "osxfuse", "9p", "ceph"} {
		if strings.Contains(name, bad) {
			return name
		}
	}
	return ""
}
