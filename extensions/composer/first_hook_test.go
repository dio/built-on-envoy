// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

//go:build !lite

package composer_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"go/parser"
	"go/token"
	"math/big"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"

	sdk "github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared/fake"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared/mocks"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"gopkg.in/yaml.v3"
)

// Envoy does not always start a filter at its request headers. The composite
// filter can create a filter at the request trailers, and the response hooks
// and OnLocalReply run on a filter whose request headers never ran. The Go SDK
// does not recover a panic, so a panic in any hook ends the Envoy process.
//
// This test calls every hook of every built-in plugin as the first hook of a
// new filter. Every plugin directory with a manifest must have an entry in
// firstHookPlugins.

// wrapFirstHookFactory can be replaced from the init function of another test
// file to run this test against a wrapped config factory. A wrapper that is
// applied where the plugins register needs no change here.
var wrapFirstHookFactory = func(_ string, f shared.HttpFilterConfigFactory) shared.HttpFilterConfigFactory {
	return f
}

// The request hooks that can be the first hook of a request.
const (
	hookHeaders    = "request headers"
	hookHeadersEnd = "request headers, end of stream"
	hookBody       = "request body"
	hookBodyEnd    = "request body, end of stream"
	hookTrailers   = "request trailers"
)

type firstHookPlugin struct {
	// config is used as the listener config and, unless perRoute is set, as the
	// per-route config. For a plugin that enforces something it is a config that
	// does not let the request of this test through.
	config   string
	perRoute string
	// noPerRoute is set for a plugin without per-route config.
	noPerRoute bool
	// enforces is set for a plugin that can reject or hold a request. A request
	// hook that comes first must then not let the request through, unless the
	// hook is listed in allows.
	enforces bool
	// allows lists the known request hooks that let the request through.
	allows []string
	// panics maps a hook with a known panic, when there is a config, to a
	// function that the stack of the panic names.
	panics map[string]string
	// skip says why the entry has no filter to test.
	skip string
}

func firstHookPlugins(t *testing.T) map[string]firstHookPlugin {
	dir := t.TempDir()
	return map[string]firstHookPlugin{
		"anthropic-messages-decoder": {config: `{}`},
		"azure-content-safety": {
			config:   `{"endpoint": "http://127.0.0.1:1", "api_key": {"inline": "key"}}`,
			enforces: true,
			// A request without a body has no content to check.
			allows: []string{hookHeadersEnd},
		},
		"bedrock-guardrails": {
			config: `{"bedrock_cluster": "bedrock", "bedrock_endpoint": "example.com",
				"bedrock_api_key": "key", "bedrock_guardrails": [{"identifier": "g", "version": "1"}]}`,
			enforces: true,
			// A request without a body has no content to check.
			allows: []string{hookHeadersEnd},
		},
		"cedar-auth": {
			config: `{"policy": {"inline": "forbid(principal, action, resource);"},
				"principal_type": "User", "principal_id_header": "x-user-id"}`,
			enforces: true,
			// The policy is evaluated at the request headers only.
			allows: []string{hookBody, hookBodyEnd, hookTrailers},
		},
		"chat-completions-decoder": {config: `{}`},
		"cluster-router": {
			config:     `{"envoy_id": "a", "advertise_listen": "127.0.0.1:0"}`,
			noPerRoute: true,
		},
		"dynamic-fault-injection": {
			config: `{"endpoints": [{"match": {"prefix": "/"}, "responses": [
				{"status": 503, "resolution": 100, "distribution": {"p0.0": "1ms", "p100.0": "1ms"}}]}]}`,
			perRoute: `{"responses": [
				{"status": 503, "resolution": 100, "distribution": {"p0.0": "1ms", "p100.0": "1ms"}}]}`,
		},
		"example-go":  {config: `{}`},
		"file-server": {config: fmt.Sprintf(`{"path_mappings": [{"request_path_prefix": "/", "file_path_prefix": %q}]}`, dir)},
		"goplugin-loader": {
			skip: "it loads other plugins and has no filter of its own",
		},
		"jwe-decrypt": {config: jweConfig(t)},
		"llm-proxy": {
			config: `{"llm_configs": [{"matcher": {"prefix": "/v1/chat/completions"}, "kind": "openai"}]}`,
		},
		"mcp-openapi": {
			config: fmt.Sprintf(`{"bridge_config_path": %q, "spec": {"inline": %q}}`,
				filepath.Join(dir, "bridge.json"), openAPISpec),
			noPerRoute: true,
		},
		"opa": {
			config:   `{"policies": [{"inline": "package envoy.authz\ndefault allow := false"}]}`,
			enforces: true,
		},
		"openapi-validator": {
			config:   fmt.Sprintf(`{"spec": {"inline": %q}}`, openAPISpec),
			enforces: true,
			// The body is validated against the route that the request headers
			// match, and there is no route without them.
			panics: map[string]string{
				hookBodyEnd:  "openapi3filter.ValidateRequest(",
				hookTrailers: "openapi3filter.ValidateRequest(",
			},
		},
		"openfga": {
			config: `{"cluster": "openfga", "openfga_host": "openfga", "store_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
				"user": {"value": "user:a"}, "rules": [{"relation": {"value": "viewer"}, "object": {"value": "doc:a"}}]}`,
			enforces: true,
			// The check starts at the request headers only.
			allows: []string{hookBody, hookBodyEnd, hookTrailers},
		},
		"saml": {
			config:   samlConfig(t),
			enforces: true,
			// The session is checked at the request headers only.
			allows: []string{hookBody, hookBodyEnd, hookTrailers},
		},
		"token-exchange": {
			config: `{"cluster": "sts", "token_exchange_url": "https://sts.example.com/token",
				"client_id": "id", "client_secret": "secret"}`,
			enforces: true,
			// The token is exchanged at the request headers only.
			allows: []string{hookBody, hookBodyEnd, hookTrailers},
		},
		"coraza-waf": {
			config:   `{"directives": ["SecRuleEngine On", "SecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,deny,status:403\""]}`,
			enforces: true,
			// The transaction is created at the request headers only.
			allows: []string{hookBody, hookBodyEnd, hookTrailers},
		},
	}
}

const openAPISpec = `{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {
	"/v1/chat/completions": {"post": {
		"requestBody": {"required": true, "content": {"application/json": {"schema": {
			"type": "object", "required": ["absent"], "properties": {"absent": {"type": "string"}}}}}},
		"responses": {"200": {"description": "ok"}}}}}}`

const requestBody = `{"model": "gpt-4", "messages": [{"role": "user", "content": "hello"}]}`

type firstHook struct {
	name string
	// call returns whether the hook let the stream continue.
	call func(f shared.HttpFilter) bool
}

func requestHeaders() *fake.FakeHeaderMap {
	return fake.NewFakeHeaderMap(map[string][]string{
		":method": {"POST"}, ":path": {"/v1/chat/completions"}, ":authority": {"example.com"},
		":scheme": {"http"}, "host": {"example.com"}, "content-type": {"application/json"},
		"content-length": {strconv.Itoa(len(requestBody))},
	})
}

func responseHeaders() *fake.FakeHeaderMap {
	return fake.NewFakeHeaderMap(map[string][]string{":status": {"200"}, "content-type": {"application/json"}})
}

func trailers() *fake.FakeHeaderMap {
	return fake.NewFakeHeaderMap(map[string][]string{"x-trailer": {"1"}})
}

func body() *fake.FakeBodyBuffer { return fake.NewFakeBodyBuffer([]byte(requestBody)) }

func firstHooks() []firstHook {
	headers := func(end bool) func(shared.HttpFilter) bool {
		return func(f shared.HttpFilter) bool {
			return f.OnRequestHeaders(requestHeaders(), end) == shared.HeadersStatusContinue
		}
	}
	reqBody := func(end bool) func(shared.HttpFilter) bool {
		return func(f shared.HttpFilter) bool {
			return f.OnRequestBody(body(), end) == shared.BodyStatusContinue
		}
	}
	respHeaders := func(end bool) func(shared.HttpFilter) bool {
		return func(f shared.HttpFilter) bool {
			return f.OnResponseHeaders(responseHeaders(), end) == shared.HeadersStatusContinue
		}
	}
	respBody := func(end bool) func(shared.HttpFilter) bool {
		return func(f shared.HttpFilter) bool {
			return f.OnResponseBody(body(), end) == shared.BodyStatusContinue
		}
	}
	return []firstHook{
		{hookHeaders, headers(false)},
		{hookHeadersEnd, headers(true)},
		{hookBody, reqBody(false)},
		{hookBodyEnd, reqBody(true)},
		{hookTrailers, func(f shared.HttpFilter) bool {
			return f.OnRequestTrailers(trailers()) == shared.TrailersStatusContinue
		}},
		{"response headers", respHeaders(false)},
		{"response headers, end of stream", respHeaders(true)},
		{"response body", respBody(false)},
		{"response body, end of stream", respBody(true)},
		{"response trailers", func(f shared.HttpFilter) bool {
			return f.OnResponseTrailers(trailers()) == shared.TrailersStatusContinue
		}},
		{"local reply", func(f shared.HttpFilter) bool {
			f.OnLocalReply(503, shared.UnsafeEnvoyBuffer{}, false)
			return true
		}},
		{"stream complete", func(f shared.HttpFilter) bool { f.OnStreamComplete(); return true }},
		{"destroy", func(f shared.HttpFilter) bool { f.OnDestroy(); return true }},
	}
}

// allowAnyCall lets every method of a mock be called any number of times and
// return zero values. Expectations set before this call take precedence.
func allowAnyCall(recorder any, iface reflect.Type) {
	rec := reflect.ValueOf(recorder)
	for i := range iface.NumMethod() {
		method := rec.MethodByName(iface.Method(i).Name)
		args := make([]reflect.Value, method.Type().NumIn())
		for j := range args {
			args[j] = reflect.ValueOf(gomock.Any())
		}
		method.Call(args)[0].Interface().(*gomock.Call).AnyTimes()
	}
}

func buffer(s string) shared.UnsafeEnvoyBuffer {
	return fake.NewFakeHeaderMap(map[string][]string{"k": {s}}).GetOne("k")
}

// newStreamHandle returns a handle for one stream. responded is set when the
// filter sends a local response.
func newStreamHandle(t *testing.T, perRoute any, responded *bool) *mocks.MockHttpFilterHandle {
	ctrl := gomock.NewController(t)
	handle := mocks.NewMockHttpFilterHandle(ctrl)
	e := handle.EXPECT()

	e.GetMostSpecificConfig().Return(perRoute).AnyTimes()
	e.SendLocalResponse(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Do(func(uint32, [][2]string, []byte, string) { *responded = true }).AnyTimes()

	reqHeaders, respHeaders, reqTrailers, respTrailers := requestHeaders(), responseHeaders(), trailers(), trailers()
	reqBody, respBody := body(), body()
	reqReceived, respReceived := fake.NewFakeBodyBuffer(nil), fake.NewFakeBodyBuffer(nil)
	e.RequestHeaders().Return(reqHeaders).AnyTimes()
	e.ResponseHeaders().Return(respHeaders).AnyTimes()
	e.RequestTrailers().Return(reqTrailers).AnyTimes()
	e.ResponseTrailers().Return(respTrailers).AnyTimes()
	e.BufferedRequestBody().Return(reqBody).AnyTimes()
	e.ReceivedRequestBody().Return(reqReceived).AnyTimes()
	e.BufferedResponseBody().Return(respBody).AnyTimes()
	e.ReceivedResponseBody().Return(respReceived).AnyTimes()

	attributes := map[shared.AttributeID]string{
		shared.AttributeIDRequestPath:   "/v1/chat/completions",
		shared.AttributeIDRequestMethod: "POST",
		shared.AttributeIDRequestScheme: "http",
		shared.AttributeIDRequestHost:   "example.com",
		shared.AttributeIDSourceAddress: "10.0.0.1:1234",
	}
	e.GetAttributeString(gomock.Any()).DoAndReturn(func(id shared.AttributeID) (shared.UnsafeEnvoyBuffer, bool) {
		value, ok := attributes[id]
		return buffer(value), ok
	}).AnyTimes()

	metadata := map[string]any{}
	e.SetMetadata(gomock.Any(), gomock.Any(), gomock.Any()).
		Do(func(namespace, key string, value any) { metadata[namespace+"/"+key] = value }).AnyTimes()
	e.GetMetadataString(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ shared.MetadataSourceType, namespace, key string) (shared.UnsafeEnvoyBuffer, bool) {
			value, ok := metadata[namespace+"/"+key].(string)
			return buffer(value), ok
		}).AnyTimes()
	e.GetMetadataNumber(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ shared.MetadataSourceType, namespace, key string) (float64, bool) {
			value, ok := metadata[namespace+"/"+key].(int64)
			return float64(value), ok
		}).AnyTimes()

	scheduler := mocks.NewMockScheduler(ctrl)
	scheduler.EXPECT().Schedule(gomock.Any()).AnyTimes()
	e.GetScheduler().Return(scheduler).AnyTimes()

	allowAnyCall(e, reflect.TypeFor[shared.HttpFilterHandle]())
	return handle
}

// builtInPlugins returns the names in the plugin manifests, after checking that
// every plugin package that plugins.go imports has a manifest.
func builtInPlugins(t *testing.T) []string {
	paths, err := filepath.Glob("*/manifest.yaml")
	require.NoError(t, err)
	var names, dirs []string
	for _, path := range paths {
		data, readErr := manifestFiles.ReadFile(path)
		require.NoError(t, readErr)
		var manifest Manifest
		require.NoError(t, yaml.Unmarshal(data, &manifest))
		names = append(names, manifest.Name)
		dirs = append(dirs, filepath.Dir(path))
	}

	file, err := parser.ParseFile(token.NewFileSet(), "plugins.go", nil, parser.ImportsOnly)
	require.NoError(t, err)
	require.NotEmpty(t, file.Imports)
	for _, spec := range file.Imports {
		_, rest, ok := strings.Cut(strings.Trim(spec.Path.Value, `"`), "/extensions/composer/")
		require.True(t, ok, "unexpected import in plugins.go: %s", spec.Path.Value)
		dir, _, _ := strings.Cut(rest, "/")
		require.Contains(t, dirs, dir, "plugins.go imports %s, which has no manifest.yaml", dir)
	}
	return names
}

// callRecovered calls the hook and returns the panic and its stack, if any.
func callRecovered(call func() bool) (continued bool, panicked string) {
	defer func() {
		if r := recover(); r != nil {
			panicked = fmt.Sprintf("%v\n%s", r, debug.Stack())
		}
	}()
	return call(), ""
}

func TestEveryHookCanBeFirst(t *testing.T) {
	plugins := firstHookPlugins(t)
	names := builtInPlugins(t)
	for name := range plugins {
		require.Contains(t, names, name, "firstHookPlugins has an entry without a manifest")
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			plugin, ok := plugins[name]
			require.True(t, ok, "add %q to firstHookPlugins", name)
			if plugin.skip != "" {
				t.Skip(plugin.skip)
			}
			testEveryHookFirst(t, name, &plugin)
		})
	}
}

func testEveryHookFirst(t *testing.T, name string, plugin *firstHookPlugin) {
	configFactory := sdk.GetHttpFilterConfigFactory(name)
	require.NotNil(t, configFactory, "%q is not registered", name)
	configFactory = wrapFirstHookFactory(name, configFactory)

	ctrl := gomock.NewController(t)
	configHandle := mocks.NewMockHttpFilterConfigHandle(ctrl)
	scheduler := mocks.NewMockScheduler(ctrl)
	scheduler.EXPECT().Schedule(gomock.Any()).AnyTimes()
	configHandle.EXPECT().GetScheduler().Return(scheduler).AnyTimes()
	allowAnyCall(configHandle.EXPECT(), reflect.TypeFor[shared.HttpFilterConfigHandle]())

	listener, err := configFactory.Create(configHandle, []byte(plugin.config))
	require.NoError(t, err)
	t.Cleanup(listener.OnDestroy)

	routeJSON := plugin.config
	if plugin.perRoute != "" {
		routeJSON = plugin.perRoute
	}
	perRoute, err := configFactory.CreatePerRoute([]byte(routeJSON))
	require.NoError(t, err)
	if plugin.noPerRoute {
		require.Nil(t, perRoute, "the plugin has a per-route config, remove noPerRoute")
	} else {
		require.NotNil(t, perRoute, "the plugin has no per-route config, set noPerRoute")
	}

	// Some plugins refuse an empty listener config.
	empty, err := configFactory.Create(configHandle, nil)
	if err != nil {
		empty, err = configFactory.Create(configHandle, []byte(`{}`))
	}
	if err == nil {
		t.Cleanup(empty.OnDestroy)
	} else {
		t.Logf("no empty listener config: %v", err)
		empty = nil
	}

	variants := []struct {
		name       string
		factory    shared.HttpFilterFactory
		perRoute   any
		configured bool
	}{
		{"listener config", listener, nil, true},
		{"listener and per-route config", listener, perRoute, true},
		{"no config", empty, nil, false},
		{"per-route config", empty, perRoute, true},
	}
	for _, variant := range variants {
		if variant.factory == nil || (plugin.noPerRoute && variant.perRoute != nil) {
			continue
		}
		t.Run(variant.name, func(t *testing.T) {
			for _, hook := range firstHooks() {
				t.Run(hook.name, func(t *testing.T) {
					var responded bool
					filter := variant.factory.Create(newStreamHandle(t, variant.perRoute, &responded))
					continued, panicked := callRecovered(func() bool { return hook.call(filter) })

					if known := plugin.panics[hook.name]; variant.configured && known != "" {
						require.Contains(t, panicked, known, "not the known panic, update panics")
						t.Skipf("known panic: %s", strings.SplitN(panicked, "\n", 2)[0])
					}
					require.Empty(t, panicked, "panic when %s comes first", hook.name)

					requestHook := slices.Contains(
						[]string{hookHeaders, hookHeadersEnd, hookBody, hookBodyEnd, hookTrailers}, hook.name)
					if variant.configured && plugin.enforces && requestHook {
						allowed := continued && !responded
						require.Equal(t, slices.Contains(plugin.allows, hook.name), allowed,
							"request allowed when %s comes first", hook.name)
					}

					// Envoy ends every stream with these two.
					_, panicked = callRecovered(func() bool {
						filter.OnStreamComplete()
						filter.OnDestroy()
						return true
					})
					require.Empty(t, panicked, "panic at the end of a stream that started at %s", hook.name)
				})
			}
		})
	}
}

// samlConfig returns a SAML config with inline IdP metadata.
func samlConfig(t *testing.T) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	metadata := fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com">`+
		`<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`+
		`<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>`+
		`<X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>`+
		`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>`+
		`</IDPSSODescriptor></EntityDescriptor>`, base64.StdEncoding.EncodeToString(der))
	config, err := json.Marshal(map[string]any{
		"entity_id":        "https://sp.example.com",
		"acs_path":         "/saml/acs",
		"idp_metadata_xml": map[string]string{"inline": metadata},
	})
	require.NoError(t, err)
	return string(config)
}

// jweConfig returns a jwe-decrypt config with a new RSA key.
func jweConfig(t *testing.T) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	block := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return fmt.Sprintf(`{"algorithm": "RSA-OAEP-256", "private_key": {"inline": %q}}`,
		base64.StdEncoding.EncodeToString(block))
}
