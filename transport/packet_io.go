package transport

import (
	"context"
	"errors"
	"net/netip"
)

var ErrTransportClosed = errors.New("packet transport is closed")

type Packet struct {
	Source      netip.Addr
	Destination netip.Addr
	Segment     []byte
}

type PacketTransport interface {
	Send(Packet) error
	Receive(context.Context) (Packet, error)
	Close() error
}
