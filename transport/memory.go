package transport

import (
	"context"
	"errors"
	"net/netip"
	"sync"
)

var ErrUnexpectedDestination = errors.New("unexpected packet destination")

type MemoryLink struct {
	addresses  [2]netip.Addr
	incoming   [2]chan Packet
	closed     chan struct{}
	closedOnce sync.Once
}

func NewMemoryLink(a, b netip.Addr) (*MemoryEndpoint, *MemoryEndpoint) {
	link := &MemoryLink{
		addresses: [2]netip.Addr{a, b},
		incoming: [2]chan Packet{
			make(chan Packet, 16),
			make(chan Packet, 16),
		},
		closed: make(chan struct{}),
	}

	return &MemoryEndpoint{link: link, index: 0},
		&MemoryEndpoint{link: link, index: 1}
}

type MemoryEndpoint struct {
	link  *MemoryLink
	index int
}

func (e *MemoryEndpoint) Send(packet Packet) error {
	select {
	case <-e.link.closed:
		return ErrTransportClosed
	default:
	}

	packet.Source = e.link.addresses[e.index]

	peerIndex := 1 - e.index
	if packet.Destination != e.link.addresses[peerIndex] {
		return ErrUnexpectedDestination
	}

	select {
	case <-e.link.closed:
		return ErrTransportClosed
	case e.link.incoming[peerIndex] <- packet:
		return nil
	}
}

func (e *MemoryEndpoint) Receive(ctx context.Context) (Packet, error) {
	select {
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	case <-e.link.closed:
		return Packet{}, ErrTransportClosed
	case packet := <-e.link.incoming[e.index]:
		packet.Segment = append([]byte(nil), packet.Segment...)
		return packet, nil
	}
}

func (e *MemoryEndpoint) Close() error {
	e.link.closedOnce.Do(func() {
		close(e.link.closed)
	})
	return nil
}
