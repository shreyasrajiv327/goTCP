package tcp

import "net/netip"

type Connection struct {
	LocalPort          uint16
	RemotePort         uint16
	State              State
	SendUnacknowledged uint32 // SND.UNA: oldest sequence number not yet acknowledged
	SendNext           uint32 // SND.NXT: next sequence number to send
	ReceiveNext        uint32 // RCV.NXT: next sequence number expected from the peer

	localAddress  netip.Addr
	remoteAddress netip.Addr
	sendBuffer    []byte
	outOfOrder    map[uint32]byte
}

func NewConnection(localPort, remotePort uint16) *Connection {
	return &Connection{
		LocalPort:  localPort,
		RemotePort: remotePort,
		State:      StateClosed,
	}
}
