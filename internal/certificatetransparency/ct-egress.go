package certificatetransparency

import (
	"context"
	"log"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// socks5 egress rotation. CDN-fronted logs token-bucket sustained pulling
// per source IP at a few hundred entries/s regardless of client-side
// parallelism - measured on cloudflare nimbus2027 where one egress shapes
// to ~300/s while the log grows at ~260/s. distributing dials across
// independent socks5 egress endpoints multiplies the budget linearly:
// measured 1664/346/258/237/s simultaneously through four egress paths
// with zero 429s, where the same aggregate through one IP triggered
// hundreds of 429s per minute.
//
// rotation happens per-dial, not per-request: keepalive connections pin
// their egress for their lifetime, which spreads load statistically while
// avoiding socks5 handshake overhead per request. failed dials rotate to
// the next endpoint inside the same call, so a dead proxy costs at most
// one dial timeout per rotation epoch instead of failing the request.
type egressRotator struct {
	dialers []proxy.ContextDialer
	counter atomic.Uint64
}

var egress atomic.Pointer[egressRotator]

// initEgressProxies builds the rotator from configured socks5 endpoints
// (host:port). Called once during watcher startup; nil/empty disables
// rotation and keeps direct dialing.
func initEgressProxies(endpoints []string) {
	if len(endpoints) == 0 {
		return
	}

	forward := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	r := &egressRotator{}
	for _, ep := range endpoints {
		d, err := proxySOCKS5("tcp4", ep, forward)
		if err != nil {
			log.Printf("egress proxy '%s' invalid, skipping: %s\n", ep, err)
			continue
		}
		r.dialers = append(r.dialers, d)
	}
	if len(r.dialers) == 0 {
		log.Println("egress proxies configured but none usable - direct dialing")
		return
	}
	egress.Store(r)
	log.Printf("egress rotation active across %d socks5 endpoints\n", len(r.dialers))
}

// proxySOCKS5 wraps proxy.SOCKS5 keeping only the ContextDialer capability
// the transport needs.
func proxySOCKS5(network, address string, forward *net.Dialer) (proxy.ContextDialer, error) {
	d, err := proxy.SOCKS5(network, address, nil, forward)
	if err != nil {
		return nil, err
	}
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd, nil
	}
	// x/net socks5 always implements context when the forward dialer does;
	// this branch is defensive.
	return nil, errUnsupportedDialer
}

var errUnsupportedDialer = errorString("socks5 dialer lacks context support")

type errorString string

func (e errorString) Error() string { return string(e) }

// dialContext routes the dial through the next egress endpoint. On failure
// it rotates onward - a dead endpoint never fails the dial as long as any
// other endpoint works.
func (r *egressRotator) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	n := len(r.dialers)
	start := r.counter.Add(1) % uint64(n)
	var err error
	for i := 0; i < n; i++ {
		var conn net.Conn
		conn, err = r.dialers[(start+uint64(i))%uint64(n)].DialContext(ctx, "tcp4", addr)
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}
