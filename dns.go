package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// Home routers drop queries when many arrive at once, and a lost query looks
// the same as a name that does not exist. So: few at a time, and try again.
const (
	dnsWorkers  = 8
	dnsAttempts = 3
	dnsTimeout  = 4 * time.Second
)

var (
	dnsSlots = make(chan struct{}, dnsWorkers)
	dnsLost  atomic.Int64 // lookups that failed every time
)

// isNotFound tells a name that does not exist from a lookup that failed.
func isNotFound(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}

// retryDNS runs a lookup until it gets an answer, even if the answer is that
// the name does not exist.
func retryDNS(lookup func(ctx context.Context) error) error {
	dnsSlots <- struct{}{}
	defer func() { <-dnsSlots }()
	var err error
	for i := 0; i < dnsAttempts; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * 300 * time.Millisecond)
		}
		ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
		err = lookup(ctx)
		cancel()
		if err == nil || isNotFound(err) {
			return err
		}
	}
	dnsLost.Add(1)
	return err
}

func resolveHost(name string) (addrs []string, err error) {
	err = retryDNS(func(ctx context.Context) error {
		addrs, err = net.DefaultResolver.LookupHost(ctx, name)
		return err
	})
	return addrs, err
}

func canonicalName(name string) string {
	var target string
	if retryDNS(func(ctx context.Context) (err error) {
		target, err = net.DefaultResolver.LookupCNAME(ctx, name)
		return err
	}) != nil {
		return ""
	}
	return strings.TrimSuffix(target, ".")
}
