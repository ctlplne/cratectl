// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A database that has fallen silent, behind a broken network or on a frozen
// machine, must not hold requests for ever.
const (
	// connectTimeout is for each server of the DSN, unless that has a
	// connect_timeout of its own.
	connectTimeout = 5 * time.Second
	pingTimeout    = 3 * time.Second
	// silenceLimit is longer than any statement of the runtime may take, which
	// the database itself ends after 30 seconds.
	silenceLimit = 40 * time.Second
)

// openPool makes the pool of the runtime.
func openPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if config.ConnConfig.ConnectTimeout == 0 {
		config.ConnConfig.ConnectTimeout = connectTimeout
	}
	var pool *pgxpool.Pool
	config.ShouldPing = func(parent context.Context, p pgxpool.ShouldPingParams) bool {
		if p.IdleDuration <= time.Second {
			return false
		}
		ctx, cancel := context.WithTimeout(parent, pingTimeout)
		defer cancel()
		if p.Conn.Ping(ctx) == nil {
			return false
		}
		// The other idle connections went the same way. Without this each of
		// them would be waited for in turn.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil {
			pool.Reset()
		}
		// The driver's own ping fails at once now, and it drops the connection.
		return true
	}
	config.ConnConfig.AfterNetConnect = func(_ context.Context, _ *pgconn.Config, c net.Conn) (net.Conn, error) {
		return &boundedConn{Conn: c, limit: silenceLimit}, nil
	}
	pool, err = pgxpool.NewWithConfig(ctx, config)
	return pool, err
}

// boundedConn fails a read or a write that makes no progress within the limit,
// unless the driver has set a deadline of its own.
type boundedConn struct {
	net.Conn
	limit time.Duration

	mu          sync.Mutex
	read, write time.Time
}

func (c *boundedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.read.IsZero() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.limit))
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *boundedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.write.IsZero() {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.limit))
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *boundedConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.read, c.write = t, t
	return c.Conn.SetDeadline(t)
}

func (c *boundedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.read = t
	return c.Conn.SetReadDeadline(t)
}

func (c *boundedConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.write = t
	return c.Conn.SetWriteDeadline(t)
}
