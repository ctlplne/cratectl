//go:build !darwin && !linux

// SPDX-License-Identifier: BUSL-1.1
package blob

import "errors"

func diskSpace(string) (free, total int64, err error) {
	return 0, 0, errors.New("the space of a disk is read on Linux and macOS only")
}
