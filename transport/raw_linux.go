package transport

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
)

type RawTCPTransport struct {
	fd        int
	closeOnce sync.Once
	closeErr  error
}

func NewRawTCPTransport(localAddress netip.Addr) (*RawTCPTransport, error) {
	if !localAddress.Is4() {
		return nil, fmt.Errorf("local address %s is not IPv4", localAddress)
	}

	fd, err := syscall.Socket(
		syscall.AF_INET,
		syscall.SOCK_RAW|syscall.SOCK_CLOEXEC,
		syscall.IPPROTO_TCP,
	)

	if err != nil {
		return nil, fmt.Errorf("open IPv4 TCP raw socket: %w", err)
	}

	address := &syscall.SockaddrInet4{Addr: localAddress.As4()}
	if err := syscall.Bind(fd, address); err != nil {
		bindErr := fmt.Errorf("bind raw TCP socket to %s: %w", localAddress, err)
		if closeErr := syscall.Close(fd); closeErr != nil {
			return nil, errors.Join(
				bindErr,
				fmt.Errorf("close raw TCP socket after bind failure: %w", closeErr),
			)
		}
		return nil, bindErr
	}
	return &RawTCPTransport{fd: fd}, nil
}

func (t *RawTCPTransport) Close() error {
	t.closeOnce.Do(func() {
		t.closeErr = syscall.Close(t.fd)
	})
	if t.closeErr != nil {
		return fmt.Errorf("close raw TCP socket: %w", t.closeErr)
	}
	return nil
}
func (t *RawTCPTransport) Send(packet Packet) error {
	if !packet.Destination.Is4() {
		return fmt.Errorf(
			"destination address %s is not IPv4",
			packet.Destination,
		)
	}

	destination := &syscall.SockaddrInet4{
		Addr: packet.Destination.As4(),
	}
	if err := syscall.Sendto(t.fd, packet.Segment, 0, destination); err != nil {
		return fmt.Errorf("send TCP segment to %s: %w", packet.Destination, err)
	}

	return nil
}
