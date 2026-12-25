// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// A read or write without progress ends after the limit. One that makes progress
// does not, however long it takes in all, and a deadline of the driver's own
// holds, even if it comes while a read is waiting.
func TestConnectionsEndWhenTheDatabaseFallsSilent(t *testing.T) {
	const limit = 200 * time.Millisecond
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c := &boundedConn{Conn: client, limit: limit}
	buffer := make([]byte, 8)
	go func() {
		for range 5 {
			time.Sleep(limit / 2)
			_, _ = server.Write([]byte("progress"))
		}
	}()
	for range 5 {
		if n, err := c.Read(buffer); n != 8 || err != nil {
			t.Fatal("a slow answer was given up", n, err)
		}
	}
	for what, call := range map[string]func([]byte) (int, error){"read": c.Read, "write": c.Write} {
		began := time.Now()
		if _, err := call(buffer); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(began) < limit/2 || time.Since(began) > 20*limit {
			t.Fatal("a silent", what, err, time.Since(began))
		}
	}
	// The driver ends a waiting read, and nothing prolongs that.
	c.limit = time.Minute
	go func() { time.Sleep(limit); _ = c.SetDeadline(time.Unix(1, 0)) }()
	for range 2 {
		began := time.Now()
		if _, err := c.Read(buffer); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(began) > 20*limit {
			t.Fatal("the driver's own deadline", err, time.Since(began))
		}
	}
	if err := errors.Join(c.SetReadDeadline(time.Time{}), c.SetWriteDeadline(time.Time{})); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = server.Write([]byte("goes on")) }()
	if n, err := c.Read(buffer); n != 7 || err != nil {
		t.Fatal("a read after the driver's deadline was lifted", n, err)
	}
}

// A server that takes connections and never answers ends the start of a process
// within the connection's limit for each server of the DSN.
func TestOpenGivesUpOnSilentServers(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	host := listener.Addr().String()
	began := time.Now()
	db, err := Open(context.Background(), "postgres://cratectl_app@"+host+","+host+"/silent?sslmode=disable&connect_timeout=1&target_session_attrs=read-write")
	if err == nil {
		db.Pool.Close()
		t.Fatal("opened a database that never answered")
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Fatal("waited too long for silent servers", took)
	}
}
