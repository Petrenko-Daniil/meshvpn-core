//go:build !linux

package killsessions

func openTransport() (transport, error) { return nil, ErrUnsupported }
