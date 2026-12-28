package mtp

import (
	"net"
	"testing"
	"time"
)

func TestWorkerExpiredDeadlineDoesNotSpin(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer udp.Close()

	c := &Conn{
		udp:    udp,
		closed: make(chan struct{}),
	}
	c.deadline.Store(time.Now().Add(-time.Minute))

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.worker()
	}()

	time.Sleep(150 * time.Millisecond)
	close(c.closed)
	_ = udp.SetReadDeadline(time.Now())

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not exit after close")
	}
}
