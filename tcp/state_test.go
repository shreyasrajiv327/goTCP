package tcp

import "testing"

func TestFlagValues(t *testing.T) {
	tests := []struct {
		name string
		got  uint8
		want uint8
	}{
		{"FIN", FlagFIN, 1},
		{"SYN", FlagSYN, 2},
		{"ACK", FlagACK, 16},
		{"SYN|ACK", FlagSYN | FlagACK, 18},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.got != test.want {
				t.Errorf("got %d, want %d", test.got, test.want)
			}
		})
	}
}

func TestStateString(t *testing.T) {
	if got := StateSynReceived.String(); got != "SYN-RECEIVED" {
		t.Errorf("got %q, want %q", got, "SYN-RECEIVED")
	}
}
