package quic

import (
	"net"
	"net/netip"

	"github.com/tmc/go-iroh/internal/qng/internal/monotime"
	"github.com/tmc/go-iroh/internal/qng/internal/qerr"
)

// maxPathFilterCache bounds the per-connection cache of filter verdicts. A
// connection sees a handful of remote tuples (relay, a few direct candidates),
// so a linear scan beats a map; overflow resets the cache.
const maxPathFilterCache = 8

// pathFilter is an installed filter. It is compared by pointer so the run
// loop can tell when [Conn.SetPathFilter] replaced it and drop stale verdicts.
type pathFilter struct {
	allow func(net.Addr) bool
}

type pathVerdict struct {
	addr  netip.AddrPort
	allow bool
}

// errPathsRefused closes a connection whose remaining packets all arrive on
// refused paths. NO_VIABLE_PATH is an existing QUIC transport error code; the
// close is an idle close, so nothing is sent.
var errPathsRefused = &qerr.TransportError{
	ErrorCode:    qerr.NoViablePathError,
	ErrorMessage: "path filter refused every remaining path",
}

// SetPathFilter installs allow as the connection's path filter. allow is
// called on the connection's run loop, at most once per distinct remote
// address, before a packet from that address is processed and before a NAT
// traversal probe is sent to it. It must not block. Packets on the
// connection's current remote address are not passed to allow.
//
// It only takes effect on a connection whose [Config] set RequirePathFilter.
// Until it is called, such a connection refuses every address other than its
// current remote address.
func (c *Conn) SetPathFilter(allow func(net.Addr) bool) {
	c.pathFilter.Store(&pathFilter{allow: allow})
}

// pathAllowed reports whether the connection may use remote. It must only be
// called on the run loop, and only when c.config.RequirePathFilter is set.
func (c *Conn) pathAllowed(remote netip.AddrPort) bool {
	f := c.pathFilter.Load()
	if f == nil {
		return false
	}
	if f != c.pathVerdictsFor {
		c.pathVerdictsFor = f
		c.pathVerdicts = c.pathVerdicts[:0]
	}
	for _, v := range c.pathVerdicts {
		if v.addr == remote {
			return v.allow
		}
	}
	allow := f.allow(net.UDPAddrFromAddrPort(remote))
	if len(c.pathVerdicts) == maxPathFilterCache {
		c.pathVerdicts = c.pathVerdicts[:0]
	}
	c.pathVerdicts = append(c.pathVerdicts, pathVerdict{addr: remote, allow: allow})
	return allow
}

// refusePacketPath reports whether a 1-RTT packet from remote must be dropped
// by the path filter. Packets on the current remote address are always
// accepted: that address was admitted by the first-path check or by an earlier
// call here.
func (c *Conn) refusePacketPath(remote net.Addr, rcvTime monotime.Time) bool {
	if addrsEqual(remote, c.RemoteAddr()) {
		return false
	}
	if c.pathAllowed(packetSourceAddrPort(remote)) {
		return false
	}
	c.lastRefusedRcv = rcvTime
	return true
}

// idleTimeoutError returns the error an idle connection closes with: the
// usual idle timeout, or errPathsRefused when refused packets arrived after the
// last accepted one, so the peer is alive but only on refused paths.
func (c *Conn) idleTimeoutError() error {
	if c.config.RequirePathFilter && c.lastRefusedRcv.After(c.lastPacketReceivedTime) {
		return errPathsRefused
	}
	return qerr.ErrIdleTimeout
}
