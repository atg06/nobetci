//go:build !unix

package fim

import "io/fs"

func owner(fs.FileInfo) (*int, *int) { return nil, nil }
