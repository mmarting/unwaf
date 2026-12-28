package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// tcpDial opens every TCP connection unwaf makes: requests, port checks and
// certificate checks. With --proxy, all of them go through the proxy.
var tcpDial dialFunc = (&net.Dialer{Timeout: 10 * time.Second}).DialContext

// newDialer returns the dial function for the given proxy, or a direct one when
// proxyURL is empty. A proxy that cannot be used is an error, never a silent
// fallback to a direct connection.
func newDialer(timeout time.Duration, proxyURL string) (dialFunc, error) {
	direct := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if proxyURL == "" {
		return direct.DialContext, nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", proxyURL)
	}
	switch u.Scheme {
	case "socks5", "socks5h":
		d, err := proxy.FromURL(u, direct)
		if err != nil {
			return nil, err
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("proxy %q does not support cancellation", proxyURL)
		}
		return cd.DialContext, nil
	case "http":
		return connectDialer(direct, u), nil
	}
	return nil, fmt.Errorf("unsupported proxy scheme %q (use http:// or socks5://)", u.Scheme)
}

// connectDialer tunnels TCP connections through an HTTP proxy with CONNECT.
func connectDialer(direct *net.Dialer, u *url.URL) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := direct.DialContext(ctx, network, u.Host)
		if err != nil {
			return nil, err
		}
		deadline := time.Now().Add(direct.Timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		conn.SetDeadline(deadline)
		auth := ""
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)) + "\r\n"
		}
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", addr, addr, auth)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if err != nil {
			conn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			return nil, fmt.Errorf("proxy refused %s: %s", addr, resp.Status)
		}
		conn.SetDeadline(time.Time{})
		return &bufferedConn{Conn: conn, r: br}, nil
	}
}

// bufferedConn keeps the bytes that were read past the proxy response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// pinnedDialer sends connections for the given hosts to ip, keeping the port.
// The request keeps its URL, so the Host header, the TLS server name and the
// redirects are the ones of the real site.
func pinnedDialer(dial dialFunc, ip string, hosts ...string) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			if host == h {
				return dial(ctx, network, net.JoinHostPort(ip, port))
			}
		}
		return nil, fmt.Errorf("%s is not the host being checked", host)
	}
}
