package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
	tcpipstack "gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type Engine struct {
	dev   *device.Device
	stack *netstack.Net
	user  []byte
	pass  []byte
	port  int

	mu       sync.Mutex
	listener net.Listener
	clients  map[net.Conn]struct{}

	dialTimeout time.Duration
	stopped     atomic.Bool
	hasIPv6     bool
}

type EngineOptions struct {
	Listener    net.Listener
	Port        int
	DialTimeout time.Duration
	Resolve     func(ctx context.Context, host string) ([]netip.Addr, error)
}

var (
	errStackInit    = errors.New("userspace network initialization failed")
	errWGConfig     = errors.New("WireGuard configuration failed")
	errWGUp         = errors.New("WireGuard UDP initialization failed")
	errListen       = errors.New("local proxy initialization failed")
	errEndpointDNS  = errors.New("WireGuard endpoint hostname could not be resolved")
	errCredentials  = errors.New("local proxy credentials are required")
	errNoSuitableEP = errors.New("WireGuard endpoint has no usable address")
)

func configureTCP(tnet *netstack.Net) {
	v := reflect.ValueOf(tnet).Elem().FieldByName("stack")
	if !v.IsValid() || v.Kind() != reflect.Ptr || v.IsNil() {
		return
	}
	s := (*tcpipstack.Stack)(unsafe.Pointer(v.Pointer()))
	cc := tcpip.CongestionControlOption("cubic")
	sack := tcpip.TCPSACKEnabled(true)
	rack := tcpip.TCPRecovery(tcpip.TCPRACKLossDetection)
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	delay := tcpip.TCPDelayEnabled(false)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rack)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &mod)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &delay)
}

func defaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func StartEngine(p *Profile, user, pass string, opt EngineOptions) (*Engine, error) {
	if len(user) == 0 || len(pass) == 0 || len(user) > 255 || len(pass) > 255 {
		return nil, errCredentials
	}
	endpoint, err := resolveEndpoint(p, opt.Resolve)
	if err != nil {
		return nil, err
	}
	tunDev, stack, err := netstack.CreateNetTUN(p.Addresses, p.DNS, p.MTU)
	if err != nil {
		return nil, errStackInit
	}
	configureTCP(stack)
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(p.uapi(endpoint)); err != nil {
		dev.Close()
		return nil, errWGConfig
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, errWGUp
	}
	listener := opt.Listener
	if listener == nil {
		listener, err = net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(opt.Port)))
		if err != nil {
			dev.Close()
			return nil, errListen
		}
	}
	e := &Engine{
		dev: dev, stack: stack, user: []byte(user), pass: []byte(pass),
		listener: listener, clients: map[net.Conn]struct{}{},
		dialTimeout: opt.DialTimeout, hasIPv6: p.HasIPv6(),
	}
	if e.dialTimeout <= 0 {
		e.dialTimeout = 15 * time.Second
	}
	if addr, ok := listener.Addr().(*net.TCPAddr); ok {
		e.port = addr.Port
	}
	go e.acceptLoop(listener)
	return e, nil
}

func resolveEndpoint(p *Profile, resolve func(context.Context, string) ([]netip.Addr, error)) (netip.AddrPort, error) {
	if addr, err := netip.ParseAddr(p.EndpointHost); err == nil {
		return netip.AddrPortFrom(addr, uint16(p.EndpointPort)), nil
	}
	if resolve == nil {
		resolve = defaultResolve
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := resolve(ctx, p.EndpointHost)
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, errEndpointDNS
	}
	for _, a := range addrs {
		if a.Unmap().Is4() {
			return netip.AddrPortFrom(a.Unmap(), uint16(p.EndpointPort)), nil
		}
	}
	for _, a := range addrs {
		if a.Is6() {
			return netip.AddrPortFrom(a, uint16(p.EndpointPort)), nil
		}
	}
	return netip.AddrPort{}, errNoSuitableEP
}

func (e *Engine) Port() int { return e.port }

func (e *Engine) Close() {
	if e.stopped.Swap(true) {
		return
	}
	e.mu.Lock()
	e.listener.Close()
	for c := range e.clients {
		c.Close()
	}
	e.mu.Unlock()
	e.dev.Close()
}

func (e *Engine) track(c net.Conn) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped.Load() {
		return false
	}
	e.clients[c] = struct{}{}
	return true
}

func (e *Engine) untrack(c net.Conn) {
	e.mu.Lock()
	delete(e.clients, c)
	e.mu.Unlock()
}

func (e *Engine) acceptLoop(l net.Listener) {
	failures := 0
	for {
		c, err := l.Accept()
		if err != nil {
			if e.stopped.Load() {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && failures < 50 {
				failures++
				time.Sleep(20 * time.Millisecond)
				continue
			}
			e.relisten(l)
			return
		}
		failures = 0
		if !e.track(c) {
			c.Close()
			return
		}
		go func() {
			defer e.untrack(c)
			defer c.Close()
			e.serve(c)
		}()
	}
}

func (e *Engine) relisten(old net.Listener) {
	for attempt := 0; !e.stopped.Load(); attempt++ {
		e.mu.Lock()
		if e.listener != old || e.stopped.Load() {
			e.mu.Unlock()
			return
		}
		old.Close()
		l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port)))
		if err == nil {
			e.listener = l
			e.mu.Unlock()
			go e.acceptLoop(l)
			return
		}
		e.mu.Unlock()
		delay := time.Duration(attempt+1) * 100 * time.Millisecond
		if delay > 2*time.Second {
			delay = 2 * time.Second
		}
		time.Sleep(delay)
	}
}

func (e *Engine) Rebind() error {
	if e.stopped.Load() {
		return net.ErrClosed
	}
	err := e.dev.BindUpdate()
	e.mu.Lock()
	l := e.listener
	e.mu.Unlock()
	probe, dialErr := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port)), 500*time.Millisecond)
	if dialErr != nil {
		e.relisten(l)
	} else {
		probe.Close()
	}
	return err
}

func hasSuffix(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func shouldTunnel(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return h == "youtubei.googleapis.com" || hasSuffix(h, "googlevideo.com")
}

func (e *Engine) dial(host string, port int) (net.Conn, error) {
	_, isIP := netip.ParseAddr(host)
	ctx, cancel := context.WithTimeout(context.Background(), e.dialTimeout)
	defer cancel()
	portStr := strconv.Itoa(port)
	var (
		c   net.Conn
		err error
	)
	if shouldTunnel(host) {
		target := host
		if isIP != nil {
			network := "ip4"
			if e.hasIPv6 {
				network = "ip"
			}
			if addrs, rerr := net.DefaultResolver.LookupNetIP(ctx, network, host); rerr == nil && len(addrs) > 0 {
				target = addrs[0].Unmap().String()
			}
		}
		c, err = e.stack.DialContext(ctx, "tcp", net.JoinHostPort(target, portStr))
	} else {
		c, err = (&net.Dialer{Timeout: e.dialTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(host, portStr))
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(true)
	}
	return c, nil
}

func (e *Engine) serve(c net.Conn) {
	c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReaderSize(c, 4096)
	first, err := r.Peek(1)
	if err != nil {
		return
	}
	switch {
	case first[0] == 5:
		e.serveSOCKS(c, r)
	case first[0] >= 'A' && first[0] <= 'Z':
		e.serveCONNECT(c, r)
	}
}

func (e *Engine) authorized(user, pass []byte) bool {
	u := subtle.ConstantTimeCompare(user, e.user)
	p := subtle.ConstantTimeCompare(pass, e.pass)
	return u&p == 1
}

func (e *Engine) serveSOCKS(c net.Conn, r *bufio.Reader) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	userPass := false
	for _, m := range methods {
		if m == 2 {
			userPass = true
		}
	}
	if !userPass {
		c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return
	}
	if _, err := io.ReadFull(r, head); err != nil || head[0] != 1 {
		return
	}
	user := make([]byte, int(head[1]))
	if _, err := io.ReadFull(r, user); err != nil {
		return
	}
	if _, err := io.ReadFull(r, head[:1]); err != nil {
		return
	}
	pass := make([]byte, int(head[0]))
	if _, err := io.ReadFull(r, pass); err != nil {
		return
	}
	if !e.authorized(user, pass) {
		c.Write([]byte{1, 1})
		return
	}
	if _, err := c.Write([]byte{1, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil || req[0] != 5 {
		return
	}
	if req[1] != 1 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = netip.AddrFrom16([16]byte(b)).Unmap().String()
	case 3:
		if _, err := io.ReadFull(r, head[:1]); err != nil || head[0] == 0 {
			return
		}
		b := make([]byte, int(head[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = string(b)
	default:
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := io.ReadFull(r, head); err != nil {
		return
	}
	port := int(head[0])<<8 | int(head[1])
	if port == 0 {
		return
	}
	upstream, err := e.dial(host, port)
	if err != nil {
		c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		upstream.Close()
		return
	}
	e.pipe(c, r, upstream)
}

const proxyAuthRequired = "HTTP/1.1 407 Proxy Authentication Required\r\n" +
	"Proxy-Authenticate: Basic realm=\"ytmu\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

func (e *Engine) serveCONNECT(c net.Conn, r *bufio.Reader) {
	var lines []string
	size := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		size += len(line)
		if size > 16*1024 {
			io.WriteString(c, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return
	}
	parts := strings.Fields(lines[0])
	if len(parts) != 3 || parts[0] != "CONNECT" || !strings.HasPrefix(parts[2], "HTTP/1.") {
		io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	authorized := false
	for _, h := range lines[1:] {
		name, value, ok := strings.Cut(h, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Proxy-Authorization") {
			continue
		}
		scheme, cred, _ := strings.Cut(strings.TrimSpace(value), " ")
		if !strings.EqualFold(scheme, "Basic") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
		if err != nil {
			continue
		}
		u, p, ok := strings.Cut(string(raw), ":")
		if ok && e.authorized([]byte(u), []byte(p)) {
			authorized = true
		}
	}
	if !authorized {
		io.WriteString(c, proxyAuthRequired)
		return
	}
	host, portText, err := net.SplitHostPort(parts[1])
	port, perr := strconv.Atoi(portText)
	if err != nil || perr != nil || host == "" || port < 1 || port > 65535 {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	upstream, err := e.dial(host, port)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		upstream.Close()
		return
	}
	e.pipe(c, r, upstream)
}

func (e *Engine) pipe(c net.Conn, r *bufio.Reader, upstream net.Conn) {
	if !e.track(upstream) {
		upstream.Close()
		return
	}
	defer e.untrack(upstream)
	defer upstream.Close()
	c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		io.Copy(upstream, r)
		if half, ok := upstream.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		} else {
			upstream.Close()
		}
		close(done)
	}()
	io.Copy(c, upstream)
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		half.CloseWrite()
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
	c.Close()
	upstream.Close()
	<-done
}

func (e *Engine) String() string { return fmt.Sprintf("engine(port=%d)", e.port) }
