//go:build windows

package server

import "os"

func fileOwnerInfo(fi os.FileInfo) (uid int, gid int) {
	// Windows has no POSIX uid/gid; report numeric fallback like the Node build.
	return 0, 0
}
