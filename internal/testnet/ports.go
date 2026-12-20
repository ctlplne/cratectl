// SPDX-License-Identifier: BUSL-1.1
// Package testnet holds bounded diagnostics for owned native test listeners.
package testnet

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
)

const maxTCPTable = 2 << 20

type tcpStates struct{ listen, established, timeWait, other int }

// ListenOwned never retries, kills a process or chooses a different port.
// On failure it exposes counts only, without addresses, inodes or process data.
func ListenOwned() (net.Listener, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:38443")
	if err != nil {
		return nil, fmt.Errorf("owned native listener: %w; TCP state counts: %s", err, ownedTCPStates())
	}
	return withBridgeRelay(listener), nil
}

// withBridgeRelay serves containers on Linux. Docker Desktop's host-gateway
// reaches the host's loopback, but on Linux it is the docker0 bridge's host
// address, which the loopback listener cannot receive. There the same port
// on that address relays each connection, byte for byte, to the listener;
// the address is reachable only from the host and its containers.
func withBridgeRelay(listener net.Listener) net.Listener {
	relay := BridgeRelay(listener.Addr().String())
	if relay == nil {
		return listener
	}
	return &relayedListener{Listener: listener, relay: relay}
}

// BridgeRelay relays port 38443 of the docker0 bridge's host address to
// target on Linux, so that containers reach a loopback-only listener, such
// as an owned daemon process, at host-gateway. Each connection dials target
// anew, so the relay outlives a restart of the process behind it. It
// returns nil where there is no docker0 bridge to relay from.
func BridgeRelay(target string) net.Listener {
	if runtime.GOOS != "linux" {
		return nil
	}
	bridge, err := net.InterfaceByName("docker0")
	if err != nil {
		return nil
	}
	addrs, err := bridge.Addrs()
	if err != nil {
		return nil
	}
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err != nil || ip.To4() == nil {
			continue
		}
		relay, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "38443"))
		if err != nil {
			return nil
		}
		go func() {
			for {
				in, err := relay.Accept()
				if err != nil {
					return
				}
				go func() {
					defer in.Close()
					out, err := net.Dial("tcp4", target)
					if err != nil {
						return
					}
					defer out.Close()
					done := make(chan struct{}, 2)
					go func() { io.Copy(out, in); out.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
					go func() { io.Copy(in, out); in.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
					<-done
					<-done
				}()
			}
		}()
		return relay
	}
	return nil
}

type relayedListener struct {
	net.Listener
	relay net.Listener
}

func (l *relayedListener) Close() error {
	l.relay.Close()
	return l.Listener.Close()
}

func countTCPStates(input io.Reader) (tcpStates, error) {
	var counts tcpStates
	raw, err := io.ReadAll(io.LimitReader(input, maxTCPTable+1))
	if err != nil || len(raw) > maxTCPTable {
		return tcpStates{}, errors.New("TCP table unavailable or exceeds diagnostic budget")
	}
	lines := bytes.Split(raw, []byte{'\n'})
	if len(lines) == 0 || !bytes.Contains(lines[0], []byte("local_address")) {
		return tcpStates{}, errors.New("TCP table header unavailable")
	}
	for _, line := range lines[1:] {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		fields := strings.Fields(string(line))
		if len(line) > 4096 || len(fields) < 4 {
			return tcpStates{}, errors.New("TCP table row unavailable")
		}
		colon := strings.LastIndexByte(fields[1], ':')
		if colon < 0 || len(fields[1])-colon-1 != 4 {
			return tcpStates{}, errors.New("TCP port unavailable")
		}
		port, err := strconv.ParseUint(fields[1][colon+1:], 16, 16)
		if err != nil {
			return tcpStates{}, errors.New("TCP port unavailable")
		}
		if port != 38443 {
			continue
		}
		state, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil || len(fields[3]) != 2 {
			return tcpStates{}, errors.New("TCP state unavailable")
		}
		switch state {
		case 0x0a:
			counts.listen++
		case 0x01:
			counts.established++
		case 0x06:
			counts.timeWait++
		default:
			counts.other++
		}
	}
	return counts, nil
}

func ownedTCPStates() string {
	if runtime.GOOS != "linux" {
		return "unavailable on this platform"
	}
	var total tcpStates
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		input, err := os.Open(name)
		if err != nil {
			return "unavailable"
		}
		counts, err := countTCPStates(input)
		input.Close()
		if err != nil {
			return "unavailable"
		}
		total.listen += counts.listen
		total.established += counts.established
		total.timeWait += counts.timeWait
		total.other += counts.other
	}
	return fmt.Sprintf("listen=%d established=%d time_wait=%d other=%d", total.listen, total.established, total.timeWait, total.other)
}
