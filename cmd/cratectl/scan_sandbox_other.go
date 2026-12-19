//go:build !linux

// SPDX-License-Identifier: BUSL-1.1
package main

import "errors"

// landlockABI reports no Landlock outside Linux.
func landlockABI() int { return 0 }

// landlockUDP reports no UDP restriction outside Linux.
func landlockUDP() bool { return false }

func restrictSelf(sandboxSpec) error { return errors.New("Landlock is available only on Linux") }

// currentThread has nothing to identify where no sandbox runs.
func currentThread() int { return 0 }
