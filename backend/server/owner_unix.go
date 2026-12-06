//go:build !windows

package server

import (
	"os"
	"syscall"
)

func fileOwnerInfo(fi os.FileInfo) (uid int, gid int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return 0, 0
}
