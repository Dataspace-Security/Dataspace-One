//go:build !linux && !darwin && !windows

package devicefacts

func nativeProbes() Probes { return Probes{IP: localIP} }
