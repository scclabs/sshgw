package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	proxyV1MaxLineLen = 107
	proxyV2MaxExtLen  = 4096
	proxyReaderSize   = 256
)

var (
	proxyV1Prefix = []byte("PROXY ")
	proxyV2Sig    = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

	proxyBufReaderPool = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, proxyReaderSize)
		},
	}
)

// ProxyProtocolConfig configures strict HAProxy PROXY protocol v1/v2 parsing.
// Connections from peers outside AllowedPrefixes are rejected fail-closed.
type ProxyProtocolConfig struct {
	Enabled           bool
	AllowedPrefixes   []netip.Prefix
	ReadHeaderTimeout time.Duration
}

type compiledProxyProtocol struct {
	enabled    bool
	allowedSet sshgateway.CIDRSet
	timeout    time.Duration
}

func compileProxyProtocol(cfg ProxyProtocolConfig) compiledProxyProtocol {
	timeout := cfg.ReadHeaderTimeout
	if timeout <= 0 {
		timeout = 200 * time.Millisecond
	}
	filtered := make([]netip.Prefix, 0, len(cfg.AllowedPrefixes))
	for _, pfx := range cfg.AllowedPrefixes {
		if !pfx.IsValid() {
			continue
		}
		if pfx.Addr().Is4In6() {
			if pfx.Bits() < 96 {
				continue
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		// Never permit /0 wildcard prefixes (0.0.0.0/0, ::/0) in the PROXY allowlist.
		if pfx.Bits() == 0 {
			continue
		}
		filtered = append(filtered, pfx)
	}
	return compiledProxyProtocol{
		enabled:    cfg.Enabled,
		allowedSet: sshgateway.NewCIDRSet(filtered),
		timeout:    timeout,
	}
}

type remoteAddrConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

type prefixedConn struct {
	net.Conn
	prefix     []byte
	remoteAddr net.Addr
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		if len(c.prefix) == 0 {
			c.prefix = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixedConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// unwrapProxyProtocol validates that conn's TCP peer is in cfg.AllowedPrefixes
// and parses a strict PROXY protocol v1 or v2 header within ReadHeaderTimeout.
// Untrusted peers, UNKNOWN/LOCAL/AF_UNSPEC/non-STREAM headers, and malformed
// or timed-out headers are rejected fail-closed.
func unwrapProxyProtocol(conn net.Conn, cfg ProxyProtocolConfig) (net.Conn, error) {
	return unwrapProxyProtocolCompiled(conn, compileProxyProtocol(cfg))
}

func unwrapProxyProtocolCompiled(conn net.Conn, cfg compiledProxyProtocol) (net.Conn, error) {
	if !cfg.enabled {
		return conn, nil
	}
	peerIP, ok := extractRemoteAddrIP(conn.RemoteAddr())
	if !ok {
		return nil, errors.New("proxy protocol: invalid peer remote address")
	}
	if cfg.allowedSet.Empty() || !cfg.allowedSet.Contains(peerIP) {
		return nil, fmt.Errorf("proxy protocol: untrusted peer %s", peerIP)
	}

	if err := conn.SetReadDeadline(time.Now().Add(cfg.timeout)); err != nil {
		return nil, fmt.Errorf("proxy protocol: set read deadline: %w", err)
	}

	br := proxyBufReaderPool.Get().(*bufio.Reader)
	br.Reset(conn)
	defer func() {
		br.Reset(nil)
		proxyBufReaderPool.Put(br)
	}()

	hdr, err := br.Peek(len(proxyV1Prefix))
	if err != nil {
		return nil, fmt.Errorf("proxy protocol: read header: %w", err)
	}

	var clientAddr net.Addr
	switch {
	case bytes.Equal(hdr, proxyV1Prefix):
		clientAddr, err = parseProxyV1(br)
	case bytes.Equal(hdr, proxyV2Sig[:len(proxyV1Prefix)]):
		clientAddr, err = parseProxyV2(br)
	default:
		return nil, errors.New("proxy protocol: unrecognized header signature")
	}
	if err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("proxy protocol: clear read deadline: %w", err)
	}

	if buffered := br.Buffered(); buffered > 0 {
		tail := make([]byte, buffered)
		if _, err := io.ReadFull(br, tail); err != nil {
			return nil, fmt.Errorf("proxy protocol: drain buffered bytes: %w", err)
		}
		return &prefixedConn{
			Conn:       conn,
			prefix:     tail,
			remoteAddr: clientAddr,
		}, nil
	}
	return &remoteAddrConn{
		Conn:       conn,
		remoteAddr: clientAddr,
	}, nil
}

func parseProxyV1(br *bufio.Reader) (net.Addr, error) {
	var lineBuf [proxyV1MaxLineLen]byte
	line, err := readCRLFLine(br, lineBuf[:])
	if err != nil {
		return nil, fmt.Errorf("proxy protocol v1: %w", err)
	}
	fields := strings.Split(line, " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return nil, errors.New("proxy protocol v1: malformed header")
	}
	if fields[1] == "UNKNOWN" {
		return nil, errors.New("proxy protocol v1: UNKNOWN protocol is not permitted")
	}
	if len(fields) != 6 {
		return nil, errors.New("proxy protocol v1: invalid field count")
	}
	proto := fields[1]
	if proto != "TCP4" && proto != "TCP6" {
		return nil, fmt.Errorf("proxy protocol v1: unsupported protocol %q", proto)
	}
	srcIP, err := netip.ParseAddr(fields[2])
	if err != nil || srcIP.Zone() != "" {
		return nil, errors.New("proxy protocol v1: invalid source IP")
	}
	dstIP, err := netip.ParseAddr(fields[3])
	if err != nil || dstIP.Zone() != "" {
		return nil, errors.New("proxy protocol v1: invalid destination IP")
	}
	if (proto == "TCP4" && (!srcIP.Is4() || !dstIP.Is4())) ||
		(proto == "TCP6" && (!srcIP.Is6() || !dstIP.Is6())) {
		return nil, errors.New("proxy protocol v1: address family mismatch")
	}
	srcPort, err := parseProxyPort(fields[4])
	if err != nil {
		return nil, fmt.Errorf("proxy protocol v1: invalid source port: %w", err)
	}
	if _, err := parseProxyPort(fields[5]); err != nil {
		return nil, fmt.Errorf("proxy protocol v1: invalid destination port: %w", err)
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(srcIP.Unmap(), srcPort)), nil
}

func readCRLFLine(br *bufio.Reader, dst []byte) (string, error) {
	n := 0
	for n < len(dst) {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		dst[n] = b
		n++
		if b == '\n' {
			if n < 2 || dst[n-2] != '\r' {
				return "", errors.New("line must terminate with CRLF")
			}
			if bytes.IndexByte(dst[:n-2], '\r') >= 0 {
				return "", errors.New("unexpected bare CR in header")
			}
			return string(dst[:n-2]), nil
		}
	}
	return "", errors.New("header exceeds maximum length")
}

func parseProxyPort(s string) (uint16, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, errors.New("invalid port syntax")
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit port")
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 0 || p > 65535 {
		return 0, errors.New("port out of range")
	}
	return uint16(p), nil
}

func parseProxyV2(br *bufio.Reader) (net.Addr, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("proxy protocol v2: read fixed header: %w", err)
	}
	if !bytes.Equal(hdr[:12], proxyV2Sig) {
		return nil, errors.New("proxy protocol v2: invalid signature")
	}
	verCmd := hdr[12]
	if (verCmd >> 4) != 0x02 {
		return nil, errors.New("proxy protocol v2: unsupported version")
	}
	cmd := verCmd & 0x0F
	if cmd == 0x00 {
		return nil, errors.New("proxy protocol v2: LOCAL command is not permitted")
	}
	if cmd != 0x01 {
		return nil, fmt.Errorf("proxy protocol v2: invalid command %d", cmd)
	}

	famProto := hdr[13]
	af := famProto >> 4
	proto := famProto & 0x0F
	extLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if extLen > proxyV2MaxExtLen {
		return nil, fmt.Errorf("proxy protocol v2: payload length %d exceeds limit %d", extLen, proxyV2MaxExtLen)
	}

	var addrLen int
	switch af {
	case 0x00:
		return nil, errors.New("proxy protocol v2: AF_UNSPEC is not permitted")
	case 0x01:
		addrLen = 12
	case 0x02:
		addrLen = 36
	default:
		return nil, fmt.Errorf("proxy protocol v2: unsupported address family 0x%x", af)
	}
	if proto != 0x01 {
		return nil, fmt.Errorf("proxy protocol v2: unsupported transport protocol 0x%x", proto)
	}
	if extLen < addrLen {
		return nil, fmt.Errorf("proxy protocol v2: truncated address block (%d < %d)", extLen, addrLen)
	}

	var payload [64]byte
	if _, err := io.ReadFull(br, payload[:addrLen]); err != nil {
		return nil, fmt.Errorf("proxy protocol v2: read address payload: %w", err)
	}
	if extra := extLen - addrLen; extra > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(extra)); err != nil {
			return nil, fmt.Errorf("proxy protocol v2: read TLV payload: %w", err)
		}
	}

	if af == 0x01 {
		var ip [4]byte
		copy(ip[:], payload[0:4])
		srcPort := binary.BigEndian.Uint16(payload[8:10])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4(ip), srcPort)), nil
	}
	var ip [16]byte
	copy(ip[:], payload[0:16])
	srcPort := binary.BigEndian.Uint16(payload[32:34])
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom16(ip).Unmap(), srcPort)), nil
}
