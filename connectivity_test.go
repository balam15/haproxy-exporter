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
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-kit/log"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func TestParseHAProxyConfig(t *testing.T) {
	f, err := os.Open("test/haproxy_connectivity.cfg")
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()

	cfg, parseFailures, err := parseHAProxyConfig(f)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parseFailures != 0 {
		t.Errorf("want 0 parse failures, got %d", parseFailures)
	}
	if cfg.defaultsSource != "" {
		t.Errorf("want empty defaults source, got %q", cfg.defaultsSource)
	}
	if len(cfg.proxies) != 3 {
		t.Fatalf("want 3 proxies, got %d", len(cfg.proxies))
	}

	fe := cfg.proxies[0]
	if fe.kind != "frontend" || fe.name != "fe_web" {
		t.Errorf("unexpected frontend: %+v", fe)
	}
	wantBinds := []bindAddr{{"10.0.0.1", 80, 80}, {"10.0.0.1", 443, 443}}
	if !reflect.DeepEqual(fe.binds, wantBinds) {
		t.Errorf("want binds %v, got %v", wantBinds, fe.binds)
	}

	be := cfg.proxies[1]
	if be.kind != "backend" || be.name != "be_web" {
		t.Errorf("unexpected backend: %+v", be)
	}
	if be.source != "10.0.0.100" {
		t.Errorf("want backend source 10.0.0.100, got %q", be.source)
	}
	if len(be.servers) != 3 {
		t.Fatalf("want 3 servers, got %d", len(be.servers))
	}
	if be.servers[2].name != "bad" || be.servers[2].address != "192.168.1.12:9999" {
		t.Errorf("unexpected third server: %+v", be.servers[2])
	}

	ls := cfg.proxies[2]
	if ls.kind != "listen" || ls.name != "stats" {
		t.Errorf("unexpected listen: %+v", ls)
	}
	if len(ls.binds) != 1 || ls.binds[0] != (bindAddr{"127.0.0.1", 9000, 9000}) {
		t.Errorf("unexpected listen binds: %v", ls.binds)
	}
	if len(ls.servers) != 1 || ls.servers[0].source != "10.0.0.101" {
		t.Errorf("want per-server source 10.0.0.101, got %+v", ls.servers)
	}
}

func TestNormalizeBindAddr(t *testing.T) {
	tests := []struct {
		in   string
		want bindAddr
		ok   bool
	}{
		{"10.0.0.1:80", bindAddr{"10.0.0.1", 80, 80}, true},
		{":443", bindAddr{"127.0.0.1", 443, 443}, true},
		{"*:8080", bindAddr{"127.0.0.1", 8080, 8080}, true},
		{"[::1]:80", bindAddr{"::1", 80, 80}, true},
		{"ipv4@1.2.3.4:80", bindAddr{"1.2.3.4", 80, 80}, true},
		{"172.17.26.12:2414-2515", bindAddr{"172.17.26.12", 2414, 2515}, true}, // port range
		{"/run/haproxy.sock", bindAddr{}, false},
		{"unix@/run/x.sock", bindAddr{}, false},
		{"10.0.0.1", bindAddr{}, false},        // no port
		{"1.2.3.4:http", bindAddr{}, false},    // non-numeric port
		{"1.2.3.4:200-100", bindAddr{}, false}, // inverted range
	}
	for _, tt := range tests {
		got, ok := normalizeBindAddr(tt.in)
		if ok != tt.ok || got != tt.want {
			t.Errorf("normalizeBindAddr(%q) = (%v, %v), want (%v, %v)", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestBindRangeExpansion(t *testing.T) {
	const cfg = `frontend fe
    bind 1.2.3.4:100-102
backend be
    server s1 5.6.7.8:80
`
	parsed, _, err := parseHAProxyConfig(strings.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}

	frontendAddrs := func(c *ConnectivityCollector) []string {
		var addrs []string
		for _, e := range c.emissions(parsed) {
			if e.upDesc == connFrontendUp {
				addrs = append(addrs, e.labels[1]) // labels: [frontend, address]
			}
		}
		return addrs
	}

	// Expansion on: one frontend target per port in the range.
	c := NewConnectivityCollector("", time.Second, 5, true, 128, log.NewNopLogger())
	want := []string{"1.2.3.4:100", "1.2.3.4:101", "1.2.3.4:102"}
	if got := frontendAddrs(c); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("expanded binds = %v, want %v", got, want)
	}

	// Expansion off: only the first port.
	c2 := NewConnectivityCollector("", time.Second, 5, false, 128, log.NewNopLogger())
	if got := frontendAddrs(c2); len(got) != 1 || got[0] != "1.2.3.4:100" {
		t.Errorf("non-expanded binds = %v, want [1.2.3.4:100]", got)
	}

	// Cap honored: a wide range is truncated to maxPortsPerRange.
	c3 := NewConnectivityCollector("", time.Second, 5, true, 2, log.NewNopLogger())
	if got := frontendAddrs(c3); len(got) != 2 {
		t.Errorf("capped binds = %d, want 2", len(got))
	}
}

func TestFrontendBackendPath(t *testing.T) {
	const cfg = `frontend fe_app
    bind 172.17.26.7:443
    default_backend be_app
backend be_app
    server app1 172.18.22.62:443 source 172.17.26.7
    server app2 172.18.22.63:443
`
	parsed, _, err := parseHAProxyConfig(strings.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	c := NewConnectivityCollector("", time.Second, 5, true, 128, log.NewNopLogger())

	type pe struct{ frontend, backend, server, address, source string }
	var paths []pe
	for _, e := range c.emissions(parsed) {
		if e.upDesc == connPathUp {
			paths = append(paths, pe{e.labels[0], e.labels[1], e.labels[2], e.labels[3], e.labels[4]})
		}
	}
	want := []pe{
		{"fe_app", "be_app", "app1", "172.18.22.62:443", "172.17.26.7"}, // explicit server source
		{"fe_app", "be_app", "app2", "172.18.22.63:443", "172.17.26.7"}, // falls back to frontend VIP
	}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("path emissions = %+v, want %+v", paths, want)
	}
}

func TestNormalizeServerAddr(t *testing.T) {
	if got, ok := normalizeServerAddr("192.168.1.10:80", nil); !ok || got != "192.168.1.10:80" {
		t.Errorf("got (%q,%v)", got, ok)
	}
	if got, ok := normalizeServerAddr("192.168.1.10", []string{"check", "port", "8080"}); !ok || got != "192.168.1.10:8080" {
		t.Errorf("port param: got (%q,%v)", got, ok)
	}
	if _, ok := normalizeServerAddr("192.168.1.10", []string{"check"}); ok {
		t.Errorf("expected failure for address without port")
	}
	if _, ok := normalizeServerAddr("unix@/run/x.sock", nil); ok {
		t.Errorf("expected failure for unix socket server")
	}
}

// gatherUpValues collects the collector and returns a map of
// "name{sorted,labels}" -> value, for the *_up and config metrics only
// (duration metrics are non-deterministic and are ignored).
func gatherUpValues(t *testing.T, c prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("register: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		name := mf.GetName()
		if strings.HasSuffix(name, "_check_duration_seconds") {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := make([]string, 0, len(m.GetLabel()))
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			sort.Strings(labels)
			key := name
			if len(labels) > 0 {
				key += "{" + strings.Join(labels, ",") + "}"
			}
			out[key] = metricValue(m)
		}
	}
	return out
}

func metricValue(m *dto.Metric) float64 {
	switch {
	case m.Gauge != nil:
		return m.Gauge.GetValue()
	case m.Counter != nil:
		return m.Counter.GetValue()
	case m.Untyped != nil:
		return m.Untyped.GetValue()
	default:
		return 0
	}
}

func TestConnectivityCollector(t *testing.T) {
	c := NewConnectivityCollector("test/haproxy_connectivity.cfg", time.Second, 5, true, 128, log.NewNopLogger())

	// Deterministic fake probe: everything reachable except the :9999 target.
	// Also assert the expected source is bound for the stats server.
	c.check = func(source, dest string, _ time.Duration) (bool, float64, error) {
		if dest == "192.168.1.20:8080" && source != "10.0.0.101" {
			t.Errorf("expected source 10.0.0.101 for %s, got %q", dest, source)
		}
		if strings.HasSuffix(dest, ":9999") {
			return false, 0.01, nil
		}
		return true, 0.01, nil
	}

	got := gatherUpValues(t, c)

	want := map[string]float64{
		"haproxy_connectivity_config_read_success":   1,
		"haproxy_connectivity_config_parse_failures": 0,

		"haproxy_connectivity_frontend_up{address=10.0.0.1:80,frontend=fe_web}":   1,
		"haproxy_connectivity_frontend_up{address=10.0.0.1:443,frontend=fe_web}":  1,
		"haproxy_connectivity_frontend_up{address=127.0.0.1:9000,frontend=stats}": 1,

		"haproxy_connectivity_server_up{address=192.168.1.10:80,backend=be_web,server=web1,source=10.0.0.100}":  1,
		"haproxy_connectivity_server_up{address=192.168.1.11:80,backend=be_web,server=web2,source=10.0.0.100}":  1,
		"haproxy_connectivity_server_up{address=192.168.1.12:9999,backend=be_web,server=bad,source=10.0.0.100}": 0,
		"haproxy_connectivity_server_up{address=192.168.1.20:8080,backend=stats,server=s1,source=10.0.0.101}":   1,

		"haproxy_connectivity_path_up{address=192.168.1.10:80,backend=be_web,frontend=fe_web,server=web1,source=10.0.0.100}":  1,
		"haproxy_connectivity_path_up{address=192.168.1.11:80,backend=be_web,frontend=fe_web,server=web2,source=10.0.0.100}":  1,
		"haproxy_connectivity_path_up{address=192.168.1.12:9999,backend=be_web,frontend=fe_web,server=bad,source=10.0.0.100}": 0,
		"haproxy_connectivity_path_up{address=192.168.1.20:8080,backend=stats,frontend=stats,server=s1,source=10.0.0.101}":    1,
	}

	if len(got) != len(want) {
		t.Errorf("got %d metrics, want %d\ngot: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if gv, ok := got[k]; !ok {
			t.Errorf("missing metric %q", k)
		} else if gv != v {
			t.Errorf("metric %q = %v, want %v", k, gv, v)
		}
	}
}
