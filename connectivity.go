// Copyright 2018 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/prometheus/client_golang/prometheus"
)

// This file adds optional connectivity checks driven by an haproxy.cfg file.
//
// When the exporter is started with --haproxy.config-file, the config is
// parsed on every scrape and a plain TCP "connect and close" probe (the safe
// equivalent of `telnet -b <source> <destination>`) is run against:
//
//   - every frontend/listen `bind` address, and
//   - every backend/listen `server` destination, binding the local socket to
//     the source address configured for that server/backend/defaults
//     (`source` keyword) when one is present.
//
// The probe never sends any payload: it opens a TCP connection and closes it
// again, so it does not disturb the checked service. It uses Go's native
// net.Dialer rather than shelling out to a telnet binary, which avoids command
// injection and keeps timeouts fully under our control.

// cfgServer is a single `server` line of a backend/listen section.
type cfgServer struct {
	name    string
	address string // host:port
	source  string // per-server source override, "" if none
}

// bindAddr is a single bind address with a (possibly single-port) port range.
// For a single port, lo == hi.
type bindAddr struct {
	host string
	lo   int
	hi   int
}

// cfgProxy is a frontend, backend or listen section.
type cfgProxy struct {
	kind    string // "frontend", "backend" or "listen"
	name    string
	binds   []bindAddr // bind addresses, frontend/listen only
	source  string     // section-level source address, "" if none
	servers []cfgServer
}

// haproxyConfig is the subset of an haproxy.cfg we care about.
type haproxyConfig struct {
	defaultsSource string
	proxies        []cfgProxy
}

// sectionKeywords are the top-level section keywords of an haproxy.cfg. A line
// whose first token is one of these starts a new section.
var sectionKeywords = map[string]bool{
	"global":      true,
	"defaults":    true,
	"frontend":    true,
	"backend":     true,
	"listen":      true,
	"peers":       true,
	"resolvers":   true,
	"userlist":    true,
	"ring":        true,
	"mailers":     true,
	"program":     true,
	"http-errors": true,
	"cache":       true,
	"fcgi-app":    true,
}

// hostOnly strips an optional ":port" suffix and returns just the host/IP.
func hostOnly(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

// stripAddrPrefix removes HAProxy address-family prefixes such as "ipv4@" and
// reports whether the remaining address is a plain TCP one we can probe. Unix
// sockets, file descriptors and abstract namespaces are not probeable here.
func stripAddrPrefix(a string) (string, bool) {
	if i := strings.IndexByte(a, '@'); i >= 0 {
		switch a[:i] {
		case "ipv4", "ipv6":
			return a[i+1:], true
		default:
			// unix@, abns@, fd@, sockpair@, ... : not a TCP target.
			return "", false
		}
	}
	if strings.HasPrefix(a, "/") {
		// bare unix socket path
		return "", false
	}
	return a, true
}

// parsePortSpec parses a single port ("443") or a port range ("2414-2515", as
// HAProxy allows on a bind line) into inclusive lo/hi bounds.
func parsePortSpec(p string) (lo, hi int, ok bool) {
	if i := strings.IndexByte(p, '-'); i >= 0 {
		l, err1 := strconv.Atoi(p[:i])
		h, err2 := strconv.Atoi(p[i+1:])
		if err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
			return 0, 0, false
		}
		return l, h, true
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, 0, false
	}
	return n, n, true
}

// firstPort validates a port spec and returns its first (lowest) port. Used for
// `server` targets, which are always a single endpoint.
func firstPort(p string) (string, bool) {
	lo, _, ok := parsePortSpec(p)
	if !ok {
		return "", false
	}
	return strconv.Itoa(lo), true
}

// normalizeBindAddr turns a single bind address spec into a bindAddr. A missing
// or wildcard host ("", "*", "::") falls back to 127.0.0.1, so the check
// verifies local reachability of the listener.
func normalizeBindAddr(a string) (bindAddr, bool) {
	a, ok := stripAddrPrefix(a)
	if !ok {
		return bindAddr{}, false
	}
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return bindAddr{}, false
	}
	lo, hi, ok := parsePortSpec(port)
	if !ok {
		return bindAddr{}, false
	}
	if host == "" || host == "*" || host == "::" {
		host = "127.0.0.1"
	}
	return bindAddr{host: host, lo: lo, hi: hi}, true
}

// normalizeServerAddr turns a `server` address plus the rest of its line into a
// dialable host:port. When the address carries no port, a `port <n>` parameter
// on the same line is used if present (HAProxy's `check port <n>` form lands
// here as the `port` token followed by its value).
func normalizeServerAddr(addr string, params []string) (string, bool) {
	addr, ok := stripAddrPrefix(addr)
	if !ok {
		return "", false
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if port, ok = firstPort(port); ok {
			return net.JoinHostPort(host, port), true
		}
		return "", false
	}
	// No port on the address: look for an explicit `port` parameter.
	for i := 0; i+1 < len(params); i++ {
		if params[i] == "port" {
			if port, ok := firstPort(params[i+1]); ok {
				return net.JoinHostPort(addr, port), true
			}
			return "", false
		}
	}
	return "", false
}

// parseHAProxyConfig parses the bits of an haproxy.cfg needed for connectivity
// checks. It returns the extracted config, the number of lines that looked like
// a target but could not be parsed, and any read error.
func parseHAProxyConfig(r io.Reader) (*haproxyConfig, int, error) {
	cfg := &haproxyConfig{}
	var cur *cfgProxy
	inDefaults := false
	parseFailures := 0

	flush := func() {
		if cur != nil {
			cfg.proxies = append(cfg.proxies, *cur)
			cur = nil
		}
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		kw := fields[0]

		if sectionKeywords[kw] {
			flush()
			inDefaults = false
			switch kw {
			case "frontend", "backend", "listen":
				name := ""
				if len(fields) > 1 {
					name = fields[1]
				}
				cur = &cfgProxy{kind: kw, name: name}
			case "defaults":
				inDefaults = true
			}
			continue
		}

		switch kw {
		case "source":
			if len(fields) >= 2 {
				src := hostOnly(fields[1])
				if inDefaults {
					cfg.defaultsSource = src
				}
				if cur != nil {
					cur.source = src
				}
			}
		case "bind":
			if cur != nil && (cur.kind == "frontend" || cur.kind == "listen") && len(fields) >= 2 {
				for _, a := range strings.Split(fields[1], ",") {
					if a == "" {
						continue
					}
					if b, ok := normalizeBindAddr(a); ok {
						cur.binds = append(cur.binds, b)
					} else {
						parseFailures++
					}
				}
			}
		case "server":
			if cur != nil && (cur.kind == "backend" || cur.kind == "listen") && len(fields) >= 3 {
				s := cfgServer{name: fields[1]}
				params := fields[3:]
				for i := 0; i+1 < len(params); i++ {
					if params[i] == "source" {
						s.source = hostOnly(params[i+1])
					}
				}
				addr, ok := normalizeServerAddr(fields[2], params)
				if !ok {
					parseFailures++
					continue
				}
				s.address = addr
				cur.servers = append(cur.servers, s)
			}
		}
	}
	flush()
	return cfg, parseFailures, sc.Err()
}

// tcpConnectCheck opens a TCP connection to dest, optionally binding the local
// socket to source, then immediately closes it. No payload is ever sent.
func tcpConnectCheck(source, dest string, timeout time.Duration) (bool, float64, error) {
	d := net.Dialer{Timeout: timeout}
	if source != "" {
		la, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(source, "0"))
		if err != nil {
			return false, 0, fmt.Errorf("resolve source %q: %w", source, err)
		}
		d.LocalAddr = la
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", dest)
	dur := time.Since(start).Seconds()
	if err != nil {
		return false, dur, err
	}
	_ = conn.Close()
	return true, dur, nil
}

var (
	connFrontendUp = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "connectivity_frontend", "up"),
		"Result of a TCP connect check to a frontend bind address found in the HAProxy config (1 = reachable, 0 = not).",
		[]string{"frontend", "address"}, nil,
	)
	connFrontendDuration = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "connectivity_frontend", "check_duration_seconds"),
		"Duration of the TCP connect check to a frontend bind address.",
		[]string{"frontend", "address"}, nil,
	)
	connServerUp = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "connectivity_server", "up"),
		"Result of a TCP connect check to a backend server found in the HAProxy config, binding the configured source address where present (1 = reachable, 0 = not).",
		[]string{"backend", "server", "address", "source"}, nil,
	)
	connServerDuration = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "connectivity_server", "check_duration_seconds"),
		"Duration of the TCP connect check to a backend server.",
		[]string{"backend", "server", "address", "source"}, nil,
	)
	connConfigReadSuccess = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "connectivity", "config_read_success"),
		"Whether the HAProxy config file was read and parsed during the last scrape (1 = success).",
		nil, nil,
	)
	connConfigParseFailures = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "connectivity", "config_parse_failures"),
		"Number of config lines that looked like a check target but could not be parsed during the last scrape.",
		nil, nil,
	)
)

// checkFunc is the signature of the probe, swappable in tests.
type checkFunc func(source, dest string, timeout time.Duration) (bool, float64, error)

// ConnectivityCollector parses an haproxy.cfg on every scrape and exports TCP
// connectivity checks for its frontend binds and backend servers. It
// implements prometheus.Collector.
type ConnectivityCollector struct {
	configFile       string
	timeout          time.Duration
	concurrency      int
	expandRanges     bool
	maxPortsPerRange int
	logger           log.Logger
	check            checkFunc
}

// NewConnectivityCollector returns a collector that reads configFile on each
// scrape. concurrency and maxPortsPerRange are clamped to at least 1. When
// expandRanges is true, every port of a bind port range is probed (up to
// maxPortsPerRange); otherwise only the first port of a range is probed.
func NewConnectivityCollector(configFile string, timeout time.Duration, concurrency int, expandRanges bool, maxPortsPerRange int, logger log.Logger) *ConnectivityCollector {
	if concurrency < 1 {
		concurrency = 1
	}
	if maxPortsPerRange < 1 {
		maxPortsPerRange = 1
	}
	return &ConnectivityCollector{
		configFile:       configFile,
		timeout:          timeout,
		concurrency:      concurrency,
		expandRanges:     expandRanges,
		maxPortsPerRange: maxPortsPerRange,
		logger:           logger,
		check:            tcpConnectCheck,
	}
}

// Describe implements prometheus.Collector.
func (c *ConnectivityCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- connFrontendUp
	ch <- connFrontendDuration
	ch <- connServerUp
	ch <- connServerDuration
	ch <- connConfigReadSuccess
	ch <- connConfigParseFailures
}

type checkTarget struct {
	kind    string // "frontend" or "server"
	proxy   string
	name    string
	address string
	source  string
}

func (c *ConnectivityCollector) targets(cfg *haproxyConfig) []checkTarget {
	var targets []checkTarget
	seen := map[string]struct{}{}
	add := func(t checkTarget) {
		key := strings.Join([]string{t.kind, t.proxy, t.name, t.address, t.source}, "\x00")
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		targets = append(targets, t)
	}
	for _, p := range cfg.proxies {
		if p.kind == "frontend" || p.kind == "listen" {
			for _, b := range p.binds {
				end := b.lo
				if b.hi > b.lo && c.expandRanges {
					end = b.hi
					if end-b.lo+1 > c.maxPortsPerRange {
						end = b.lo + c.maxPortsPerRange - 1
						level.Warn(c.logger).Log("msg", "Bind port range exceeds max-ports-per-range; truncating probes",
							"proxy", p.name, "host", b.host, "range", fmt.Sprintf("%d-%d", b.lo, b.hi), "max", c.maxPortsPerRange)
					}
				}
				for port := b.lo; port <= end; port++ {
					add(checkTarget{kind: "frontend", name: p.name, address: net.JoinHostPort(b.host, strconv.Itoa(port))})
				}
			}
		}
		if p.kind == "backend" || p.kind == "listen" {
			for _, s := range p.servers {
				src := s.source
				if src == "" {
					src = p.source
				}
				if src == "" {
					src = cfg.defaultsSource
				}
				add(checkTarget{kind: "server", proxy: p.name, name: s.name, address: s.address, source: src})
			}
		}
	}
	return targets
}

// Collect implements prometheus.Collector.
func (c *ConnectivityCollector) Collect(ch chan<- prometheus.Metric) {
	f, err := os.Open(c.configFile)
	if err != nil {
		level.Error(c.logger).Log("msg", "Can't open HAProxy config file", "file", c.configFile, "err", err)
		ch <- prometheus.MustNewConstMetric(connConfigReadSuccess, prometheus.GaugeValue, 0)
		return
	}
	defer f.Close()

	cfg, parseFailures, err := parseHAProxyConfig(f)
	if err != nil {
		level.Error(c.logger).Log("msg", "Can't parse HAProxy config file", "file", c.configFile, "err", err)
		ch <- prometheus.MustNewConstMetric(connConfigReadSuccess, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(connConfigReadSuccess, prometheus.GaugeValue, 1)
	ch <- prometheus.MustNewConstMetric(connConfigParseFailures, prometheus.GaugeValue, float64(parseFailures))

	targets := c.targets(cfg)

	sem := make(chan struct{}, c.concurrency)
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t checkTarget) {
			defer wg.Done()
			defer func() { <-sem }()

			ok, dur, err := c.check(t.source, t.address, c.timeout)
			if err != nil {
				level.Debug(c.logger).Log("msg", "Connectivity check failed", "kind", t.kind, "proxy", t.proxy, "name", t.name, "address", t.address, "source", t.source, "err", err)
			}
			up := 0.0
			if ok {
				up = 1.0
			}
			switch t.kind {
			case "frontend":
				ch <- prometheus.MustNewConstMetric(connFrontendUp, prometheus.GaugeValue, up, t.name, t.address)
				ch <- prometheus.MustNewConstMetric(connFrontendDuration, prometheus.GaugeValue, dur, t.name, t.address)
			case "server":
				ch <- prometheus.MustNewConstMetric(connServerUp, prometheus.GaugeValue, up, t.proxy, t.name, t.address, t.source)
				ch <- prometheus.MustNewConstMetric(connServerDuration, prometheus.GaugeValue, dur, t.proxy, t.name, t.address, t.source)
			}
		}(t)
	}
	wg.Wait()
}
