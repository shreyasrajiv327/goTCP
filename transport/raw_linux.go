package transport

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

type RawTCPTransport struct {
	fd        int
	closed    chan struct{}
	mu        sync.Mutex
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
	if err := syscall.SetNonblock(fd, true); err != nil {
		setNonblockErr := fmt.Errorf("set raw TCP socket nonblocking: %w", err)
		if closeErr := syscall.Close(fd); closeErr != nil {
			return nil, errors.Join(
				setNonblockErr,
				fmt.Errorf("close raw TCP socket after setup failure: %w", closeErr),
			)
		}
		return nil, setNonblockErr
	}
	return &RawTCPTransport{
		fd:     fd,
		closed: make(chan struct{}),
	}, nil
}

func (t *RawTCPTransport) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)

		t.mu.Lock()
		t.closeErr = syscall.Close(t.fd)
		t.mu.Unlock()
	})

	if t.closeErr != nil {
		return fmt.Errorf("close raw TCP socket: %w", t.closeErr)
	}
	return nil
}

func (t *RawTCPTransport) Send(packet Packet) error {
	if !packet.Destination.Is4() {
		return fmt.Errorf("destination address %s is not IPv4", packet.Destination)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	select {
	case <-t.closed:
		return ErrTransportClosed
	default:
	}

	destination := &syscall.SockaddrInet4{
		Addr: packet.Destination.As4(),
	}
	if err := syscall.Sendto(t.fd, packet.Segment, 0, destination); err != nil {
		return fmt.Errorf("send TCP segment to %s: %w", packet.Destination, err)
	}
	return nil
}

func (t *RawTCPTransport) Receive(ctx context.Context) (Packet, error) {
	buffer := make([]byte, 65535)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return Packet{}, ctx.Err()
		case <-t.closed:
			return Packet{}, ErrTransportClosed
		default:
		}

		t.mu.Lock()
		select {
		case <-t.closed:
			t.mu.Unlock()
			return Packet{}, ErrTransportClosed
		default:
		}

		n, _, err := syscall.Recvfrom(t.fd, buffer, 0)
		t.mu.Unlock()

		if err == nil {
			packet, parseErr := parseIPv4TCPPacket(buffer[:n])
			if parseErr != nil {
				return Packet{}, fmt.Errorf("parse received IPv4 packet: %w", parseErr)
			}
			return packet, nil
		}

		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EWOULDBLOCK) {
			select {
			case <-t.closed:
				return Packet{}, ErrTransportClosed
			default:
				return Packet{}, fmt.Errorf("receive TCP packet: %w", err)
			}
		}

		select {
		case <-ctx.Done():
			return Packet{}, ctx.Err()
		case <-t.closed:
			return Packet{}, ErrTransportClosed
		case <-ticker.C:
		}
	}
}
