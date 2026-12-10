// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package integration

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	internaltesting "github.com/tetratelabs/built-on-envoy/internal/testing"
)

const (
	cedarDeny = `{"principal_type":"User","principal_id_header":"x-user-id","policy":{"inline":"forbid(principal, action, resource);"}}`
	opaDeny   = `{"policies":[{"inline":"package envoy.authz\ndefault allow := false"}]}`
)

// A Lua filter ahead of the plugin changes the route: on request it sets or
// removes the header that the routes match on and clears the route cache.
const routeChangeLua = `function envoy_on_request(h)
  local to = h:headers():get("x-reroute")
  if to == "deny" then
    h:headers():replace("x-route", "deny")
    h:clearRouteCache()
  elseif to == "open" then
    h:headers():remove("x-route")
    h:clearRouteCache()
  end
end`

// TestDeferredFilterRealEnvoy runs the composer module in a real Envoy and checks
// that the ".deferred" plugin names apply the per-route config of the route that
// the stream has when it reaches the filter, and that the plain names do not
// change.
func TestDeferredFilterRealEnvoy(t *testing.T) {
	internaltesting.SkipIfEnvoyNotSupportedByExtension(t, "composer")
	upstream := internaltesting.TestUpstreamClusterInsecure.Get()
	require.NotEmpty(t, upstream)
	host, port, err := net.SplitHostPort(upstream)
	require.NoError(t, err)

	moduleDir := t.TempDir()
	build := exec.Command("go", "build", "-trimpath", "-buildmode=c-shared", "-o", filepath.Join(moduleDir, "libcomposer.so"), "./main") // #nosec G204 -- fixed command and repository-relative package.
	build.Dir = "../../composer"
	output, err := build.CombinedOutput()
	require.NoErrorf(t, err, "build composer: %s", output)

	ports := internaltesting.FreePorts(t, 8)
	adminPort := ports[0]
	// Each listener has the route change filter and one chain under test.
	listeners := []string{
		routeListener("cedar_plain", ports[1], "cedar-auth", cedarDeny),
		routeListener("cedar_deferred", ports[2], "cedar-auth.deferred", cedarDeny),
		routeListener("opa_plain", ports[3], "opa", opaDeny),
		routeListener("opa_deferred", ports[4], "opa.deferred", opaDeny),
		localReplyListener(ports[5]),
		compositeListener(ports[6]),
	}
	bootstrap := fmt.Sprintf(`admin:
  address:
    socket_address: { address: 127.0.0.1, port_value: %d }
static_resources:
  listeners:
%s
  clusters:
    - name: upstream
      type: STATIC
      load_assignment:
        cluster_name: upstream
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: { address: %s, port_value: %s }
`, adminPort, strings.Join(listeners, ""), host, port)
	internaltesting.RunEnvoyYAML(t, ports[1], adminPort, bootstrap, map[string]string{
		"ENVOY_DYNAMIC_MODULES_SEARCH_PATH": moduleDir,
		"GODEBUG":                           "cgocheck=0",
	}, "--concurrency", "2")

	// status returns the status of one request. The first request of a listener
	// can race with its start, so it is retried until Envoy answers.
	status := func(t *testing.T, listenPort int, headers map[string]string) int {
		t.Helper()
		code := 0
		require.Eventually(t, func() bool {
			req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/anything", listenPort), nil)
			require.NoError(t, err)
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			req.Header.Set("x-user-id", "alice")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return false
			}
			defer func() { _ = resp.Body.Close() }()
			_, _ = io.Copy(io.Discard, resp.Body)
			code = resp.StatusCode
			return true
		}, 20*time.Second, 100*time.Millisecond)
		return code
	}

	const requests = 20
	count := func(t *testing.T, listenPort int, headers map[string]string, want int) {
		t.Helper()
		got := map[int]int{}
		for range requests {
			got[status(t, listenPort, headers)]++
		}
		t.Logf("%v: %v", headers, got)
		require.Equal(t, map[int]int{want: requests}, got)
	}

	plain := map[string]int{"cedar": ports[1], "opa": ports[3]}
	deferredPort := map[string]int{"cedar": ports[2], "opa": ports[4]}
	toDeny := map[string]string{"x-reroute": "deny"}
	toOpen := map[string]string{"x-route": "deny", "x-reroute": "open"}
	onDeny := map[string]string{"x-route": "deny"}
	for _, plugin := range []string{"cedar", "opa"} {
		t.Run(plugin+"/later route denies", func(t *testing.T) {
			count(t, plain[plugin], toDeny, http.StatusOK)
			count(t, deferredPort[plugin], toDeny, http.StatusForbidden)
		})
		t.Run(plugin+"/first route denies", func(t *testing.T) {
			count(t, plain[plugin], toOpen, http.StatusForbidden)
			count(t, deferredPort[plugin], toOpen, http.StatusOK)
		})
		t.Run(plugin+"/route unchanged", func(t *testing.T) {
			for _, p := range []int{plain[plugin], deferredPort[plugin]} {
				count(t, p, onDeny, http.StatusForbidden)
				count(t, p, nil, http.StatusOK)
			}
		})
	}

	// cedar answers first, so a local reply is the first hook of opa and of the
	// decoder behind it.
	t.Run("local reply ahead of the filters", func(t *testing.T) {
		count(t, ports[5], map[string]string{"x-route": "deny"}, http.StatusForbidden)
		count(t, ports[5], nil, http.StatusOK)
	})

	// The composite filter creates the delegate at the request trailers.
	t.Run("composite delegate at the request trailers", func(t *testing.T) {
		got := map[int]int{}
		for range requests {
			got[trailerStatus(t, ports[6], "yes")]++
		}
		require.Equal(t, map[int]int{http.StatusForbidden: requests}, got)
		require.Equal(t, http.StatusOK, trailerStatus(t, ports[6], "no"))
	})
}

// trailerStatus sends a chunked request with one trailer. net/http can write
// request trailers too, but a raw request makes the framing explicit.
func trailerStatus(t *testing.T, port int, value string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = fmt.Fprintf(conn, "POST /anything HTTP/1.1\r\nHost: test\r\nConnection: close\r\n"+
		"Transfer-Encoding: chunked\r\nTrailer: x-check\r\n\r\n2\r\nhi\r\n")
	require.NoError(t, err)
	// Let the headers and the body pass before the trailers arrive.
	time.Sleep(20 * time.Millisecond)
	_, err = fmt.Fprintf(conn, "0\r\nx-check: %s\r\n\r\n", value)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

func moduleFilter(name, filterName, config string) string {
	out := fmt.Sprintf(`- name: %s
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
    dynamic_module_config: { name: composer }
    filter_name: %s
`, name, filterName)
	if config != "" {
		out += fmt.Sprintf(`    filter_config:
      "@type": type.googleapis.com/google.protobuf.StringValue
      value: %q
`, config)
	}
	return out
}

func perRoute(name, filterName, config string) string {
	return fmt.Sprintf(`%s:
  "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute
  dynamic_module_config: { name: composer }
  filter_name: %s
  filter_config:
    "@type": type.googleapis.com/google.protobuf.StringValue
    value: %q
`, name, filterName, config)
}

func luaFilter() string {
	return fmt.Sprintf(`- name: envoy.filters.http.lua
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua
    default_source_code:
      inline_string: %q
`, routeChangeLua)
}

func indent(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+pad) + "\n"
}

// listener returns a listener with two routes. The route that matches
// "x-route: deny" has the given per-route config.
func listener(name string, port int, filters, denyConfig string) string {
	routes := "- match:\n    prefix: /\n    headers:\n      - name: x-route\n        string_match: { exact: deny }\n" +
		"  route: { cluster: upstream }\n"
	if denyConfig != "" {
		routes += "  typed_per_filter_config:\n" + indent(denyConfig, 4)
	}
	routes += "- match: { prefix: / }\n  route: { cluster: upstream }\n"
	router := `- name: envoy.filters.http.router
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
`
	return fmt.Sprintf(`    - name: %s
      address:
        socket_address: { address: 127.0.0.1, port_value: %d }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: %s
                http_protocol_options: { enable_trailers: true }
                http_filters:
%s                route_config:
                  virtual_hosts:
                    - name: default
                      domains: ["*"]
                      routes:
%s`, name, port, name, indent(filters+router, 18), indent(routes, 24))
}

// routeListener has one plugin with an empty listener config. The per-route
// entry uses the same plugin name as the filter.
func routeListener(name string, port int, filterName, deny string) string {
	return listener(name, port, luaFilter()+moduleFilter("plugin", filterName, ""),
		perRoute("plugin", filterName, deny))
}

func localReplyListener(port int) string {
	filters := moduleFilter("cedar", "cedar-auth.deferred", "") +
		moduleFilter("opa", "opa.deferred", `{"policies":[{"inline":"package envoy.authz\ndefault allow := true"}]}`) +
		moduleFilter("decoder", "chat-completions-decoder.deferred", `{"metadata_namespace":"decoder"}`)
	return listener("local_reply", port, filters, perRoute("cedar", "cedar-auth", cedarDeny))
}

// compositeListener runs opa as the delegate of a composite filter that matches
// on a request trailer.
func compositeListener(port int) string {
	delegate := moduleFilter("opa", "opa.deferred", opaDeny)
	delegate = strings.TrimPrefix(delegate, "- name: opa\n  typed_config:\n")
	filters := fmt.Sprintf(`- name: composite
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher
    extension_config:
      name: composite
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.http.composite.v3.Composite
    xds_matcher:
      matcher_tree:
        input:
          name: trailer
          typed_config:
            "@type": type.googleapis.com/envoy.type.matcher.v3.HttpRequestTrailerMatchInput
            header_name: x-check
        exact_match_map:
          map:
            "yes":
              action:
                name: composite-action
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.filters.http.composite.v3.ExecuteFilterAction
                  typed_config:
                    name: opa
                    typed_config:
%s`, indent(delegate, 18))
	return listener("composite", port, filters, "")
}
