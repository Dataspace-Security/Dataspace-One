//go:build !windows

package sysroot

func fallback() string { return "" }
