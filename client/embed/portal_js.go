package embed

import (
	"net/netip"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
)

// PortalNet returns the current netstack and its local address for a pinned dial.
func (c *Client) PortalNet() (*wgbackend.NetstackNet, netip.Addr, error) {
	return c.getNet()
}
