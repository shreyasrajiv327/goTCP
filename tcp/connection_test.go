package tcp

import "testing"

func TestNewConnection(t *testing.T) {
	conn := NewConnection(12345, 80)

	if conn.LocalPort != 12345 || conn.RemotePort != 80 {
		t.Errorf("ports = %d/%d, want 12345/80",
			conn.LocalPort, conn.RemotePort)
	}
	if conn.State != StateClosed {
		t.Errorf("state = %v, want CLOSED", conn.State)
	}
	if conn.SendUnacknowledged != 0 ||
		conn.SendNext != 0 ||
		conn.ReceiveNext != 0 {
		t.Errorf("sequence fields should start at zero")
	}
}
