//go:build unix

package fim

import (
	"io/fs"
	"syscall"
)

func owner(fi fs.FileInfo) (*int, *int) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, nil
	}
	u, g := int(st.Uid), int(st.Gid)
	return &u, &g
}
