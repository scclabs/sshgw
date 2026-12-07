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
	"time"
)

const (
	proxyV1MaxLineLen = 107
	proxyV2MaxExtLen  = 4096
)

var (
	proxyV1Prefix = []byte("PROXY ")
	proxyV2Sig    = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
)

// ProxyProtocolConfig configures strict HAProxy PROXY protocol v1/v2 parsing.
// Connections from peers outside AllowedPrefixes are rejected fail-closed.
type ProxyProtocolConfig struct {
	Enabled           bool
	AllowedPrefixes   []netip.Prefix
	ReadHeaderTimeout time.Duration
}

type bufferedConn struct {
	net.Conn
	r          io.Reader
	remoteAddr net.Addr
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *bufferedConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

// unwrapProxyProtocol validates that conn's TCP peer is in cfg.AllowedPrefixes
// and parses a strict PROXY protocol v1 or v2 header within ReadHeaderTimeout.
// Untrusted peers and malformed/missing/timed-out headers are rejected fail-closed.
func unwrapProxyProtocol(conn net.Conn, cfg ProxyProtocolConfig) (net.Conn, error) {
	if !cfg.Enabled {
		return conn, nil
	}
	peerIP, ok := extractRemoteAddrIP(conn.RemoteAddr())
	if !ok {
		return nil, errors.New("proxy protocol: invalid peer remote address")
	}
	if !matchAnyPrefix(peerIP, cfg.AllowedPrefixes) {
		return nil, fmt.Errorf("proxy protocol: untrusted peer %s", peerIP)
	}

	timeout := cfg.ReadHeaderTimeout
	if timeout <= 0 {
		timeout = 200 * time.Millisecond
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("proxy protocol: set read deadline: %w", err)
	}
	br := bufio.NewReaderSize(conn, 256)
	hdr, err := br.Peek(len(proxyV1Prefix))
	if err != nil {
		return nil, fmt.Errorf("proxy protocol: read header: %w", err)
	}

	var clientAddr net.Addr
	switch {
	case bytes.Equal(hdr, proxyV1Prefix):
		clientAddr, err = parseProxyV1(br, conn.RemoteAddr())
	case bytes.Equal(hdr, proxyV2Sig[:len(proxyV1Prefix)]):
		clientAddr, err = parseProxyV2(br, conn.RemoteAddr())
	default:
		return nil, errors.New("proxy protocol: unrecognized header signature")
	}
	if err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("proxy protocol: clear read deadline: %w", err)
	}

	return &bufferedConn{
		Conn:       conn,
		r:          br,
		remoteAddr: clientAddr,
	}, nil
}

func parseProxyV1(br *bufio.Reader, fallback net.Addr) (net.Addr, error) {
	line, err := readCRLFLine(br, proxyV1MaxLineLen)
	if err != nil {
		return nil, fmt.Errorf("proxy protocol v1: %w", err)
	}
	fields := strings.Split(line, " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return nil, errors.New("proxy protocol v1: malformed header")
	}
	if fields[1] == "UNKNOWN" {
		return fallback, nil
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

func readCRLFLine(br *bufio.Reader, maxLen int) (string, error) {
	buf := make([]byte, 0, 64)
	for len(buf) < maxLen {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf = append(buf, b)
		if b == '\n' {
			if len(buf) < 2 || buf[len(buf)-2] != '\r' {
				return "", errors.New("line must terminate with CRLF")
			}
			return string(buf[:len(buf)-2]), nil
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

func parseProxyV2(br *bufio.Reader, fallback net.Addr) (net.Addr, error) {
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
	if cmd != 0x00 && cmd != 0x01 {
		return nil, fmt.Errorf("proxy protocol v2: invalid command %d", cmd)
	}
	famProto := hdr[13]
	extLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if extLen > proxyV2MaxExtLen {
		return nil, fmt.Errorf("proxy protocol v2: payload length %d exceeds limit %d", extLen, proxyV2MaxExtLen)
	}
	payload := make([]byte, extLen)
	if extLen > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return nil, fmt.Errorf("proxy protocol v2: read payload: %w", err)
		}
	}
	if cmd == 0x00 {
		// LOCAL command (e.g. proxy healthcheck): keep peer address.
		return fallback, nil
	}

	af := famProto >> 4
	switch af {
	case 0x00:
		// AF_UNSPEC: keep peer address.
		return fallback, nil
	case 0x01:
		// AF_INET: 4-byte src IP, 4-byte dst IP, 2-byte src port, 2-byte dst port.
		if len(payload) < 12 {
			return nil, errors.New("proxy protocol v2: truncated IPv4 address block")
		}
		var ip [4]byte
		copy(ip[:], payload[0:4])
		srcPort := binary.BigEndian.Uint16(payload[8:10])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4(ip), srcPort)), nil
	case 0x02:
		// AF_INET6: 16-byte src IP, 16-byte dst IP, 2-byte src port, 2-byte dst port.
		if len(payload) < 36 {
			return nil, errors.New("proxy protocol v2: truncated IPv6 address block")
		}
		var ip [16]byte
		copy(ip[:], payload[0:16])
		srcPort := binary.BigEndian.Uint16(payload[32:34])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom16(ip).Unmap(), srcPort)), nil
	default:
		return nil, fmt.Errorf("proxy protocol v2: unsupported address family 0x%x", af)
	}
}
