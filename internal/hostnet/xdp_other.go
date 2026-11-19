//go:build !linux

package hostnet

// XDPAttached is Linux-only; elsewhere no XDP program can be attached.
func XDPAttached(string) (bool, error) { return false, nil }
