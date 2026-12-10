// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

//go:build !lite

package composer_test

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"

	sdk "github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared/fake"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared/mocks"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"gopkg.in/yaml.v3"

	"github.com/tetratelabs/built-on-envoy/extensions/composer/cedar"
	goplugin "github.com/tetratelabs/built-on-envoy/extensions/composer/goplugin-loader"
	"github.com/tetratelabs/built-on-envoy/extensions/composer/internal/deferred"
	"github.com/tetratelabs/built-on-envoy/extensions/composer/opa"
)

// registeredNames reads plugins.go and the manifest of each plugin that it imports.
func registeredNames(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("plugins.go")
	require.NoError(t, err)
	imports := regexp.MustCompile(`extensions/composer/([a-z-]+)(/embedded)?"`).FindAllStringSubmatch(string(src), -1)
	var names []string
	for _, m := range imports {
		raw, err := os.ReadFile(filepath.Join(m[1], "manifest.yaml")) // #nosec G304 G703 -- a directory name matched by [a-z-]+ in plugins.go.
		require.NoError(t, err)
		var manifest Manifest
		require.NoError(t, yaml.Unmarshal(raw, &manifest))
		names = append(names, manifest.Name)
	}
	require.Len(t, names, 19)
	return names
}

// Every plugin has both names. The name without the suffix is the plugin's own
// factory type, so nothing changes for a config that does not opt in.
func TestDeferredAliasForEveryPlugin(t *testing.T) {
	for _, name := range registeredNames(t) {
		plain := sdk.GetHttpFilterConfigFactory(name)
		require.NotNil(t, plain, name)
		require.NotContains(t, reflect.TypeOf(plain).String(), "deferred.", name)
		alias := sdk.GetHttpFilterConfigFactory(name + deferred.Suffix)
		require.NotNil(t, alias, "add %s to deferred.go", name)
		require.Equal(t, "*deferred.configFactory", reflect.TypeOf(alias).String(), name)
	}
}

type routeCase struct {
	name, plugin, deny, counter string
}

var routeCases = []routeCase{
	{
		name: "cedar", plugin: cedar.ExtensionName, counter: "cedar_requests_total",
		deny: `{"principal_type":"User","principal_id_header":"x-user-id","policy":{"inline":"forbid(principal, action, resource);"}}`,
	},
	{
		name: "opa", plugin: opa.ExtensionName, counter: "opa_requests_total",
		deny: `{"policies":[{"inline":"package envoy.authz\ndefault allow := false"}]}`,
	},
}

// newStream returns a stream of a filter with an empty listener config. current
// is the per-route config of the route that the stream has now.
func newStream(t *testing.T, c routeCase, name string, current *any) (shared.HttpFilter, *mocks.MockHttpFilterHandle, shared.HeaderMap) {
	t.Helper()
	ctrl := gomock.NewController(t)
	configHandle := mocks.NewMockHttpFilterConfigHandle(ctrl)
	configHandle.EXPECT().Log(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	configHandle.EXPECT().DefineCounter(c.counter, "decision").Return(shared.MetricID(1), shared.MetricsSuccess)
	factory, err := sdk.NewHttpFilterFactory(configHandle, name, nil)
	require.NoError(t, err)

	headers := fake.NewFakeHeaderMap(map[string][]string{":method": {"GET"}, ":path": {"/"}, "x-user-id": {"alice"}})
	handle := mocks.NewMockHttpFilterHandle(ctrl)
	handle.EXPECT().Log(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	handle.EXPECT().GetMostSpecificConfig().DoAndReturn(func() any { return *current }).AnyTimes()
	handle.EXPECT().GetAttributeString(gomock.Any()).Return(shared.UnsafeEnvoyBuffer{}, false).AnyTimes()
	handle.EXPECT().GetAttributeBool(gomock.Any()).Return(false, false).AnyTimes()
	handle.EXPECT().RequestHeaders().Return(headers).AnyTimes()
	return factory.Create(handle), handle, headers
}

func denyConfig(t *testing.T, c routeCase, name string) any {
	t.Helper()
	deny, err := sdk.GetHttpFilterConfigFactory(name).CreatePerRoute([]byte(c.deny))
	require.NoError(t, err)
	return deny
}

// A route that changes after chain creation: the plain name keeps the first
// route's config and passes, the deferred name denies. The per-route config is
// parsed under both names.
func TestDeferredRouteChange(t *testing.T) {
	for _, c := range routeCases {
		for _, perRouteName := range []string{c.plugin, c.plugin + deferred.Suffix} {
			t.Run(c.name+"/plain/"+perRouteName, func(t *testing.T) {
				var current any
				filter, _, headers := newStream(t, c, c.plugin, &current)
				require.Equal(t, "*shared.EmptyHttpFilter", reflect.TypeOf(filter).String())
				current = denyConfig(t, c, perRouteName)
				require.Equal(t, shared.HeadersStatusContinue, filter.OnRequestHeaders(headers, true))
			})
			t.Run(c.name+"/deferred/"+perRouteName, func(t *testing.T) {
				var current any
				filter, handle, headers := newStream(t, c, c.plugin+deferred.Suffix, &current)
				current = denyConfig(t, c, perRouteName)
				handle.EXPECT().SendLocalResponse(uint32(403), gomock.Any(), []byte("Forbidden"), gomock.Any())
				handle.EXPECT().IncrementCounterValue(shared.MetricID(1), uint64(1), "denied").Return(shared.MetricsSuccess)
				require.Equal(t, shared.HeadersStatusStop, filter.OnRequestHeaders(headers, true))
			})
		}
		// The inverse: the first route denies and the later one has no policy.
		t.Run(c.name+"/deferred/inverse", func(t *testing.T) {
			current := denyConfig(t, c, c.plugin)
			filter, _, headers := newStream(t, c, c.plugin+deferred.Suffix, &current)
			current = nil
			require.Equal(t, shared.HeadersStatusContinue, filter.OnRequestHeaders(headers, true))
		})
	}
}

// A composite filter can start a delegate at the request trailers. The plugin
// must exist with its config at that hook.
func TestDeferredTrailersFirst(t *testing.T) {
	for _, c := range routeCases {
		t.Run(c.name, func(t *testing.T) {
			var current any
			filter, handle, headers := newStream(t, c, c.plugin+deferred.Suffix, &current)
			current = denyConfig(t, c, c.plugin)
			handle.EXPECT().ReceivedRequestBody().Return(nil).AnyTimes()
			handle.EXPECT().BufferedRequestBody().Return(nil).AnyTimes()
			handle.EXPECT().SendLocalResponse(uint32(403), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
			handle.EXPECT().IncrementCounterValue(gomock.Any(), gomock.Any(), gomock.Any()).Return(shared.MetricsSuccess).AnyTimes()
			// opa decides at the trailers when it saw no headers. cedar has no
			// trailers hook, so it only must not panic.
			want := shared.TrailersStatusContinue
			if c.name == "opa" {
				want = shared.TrailersStatusStop
			}
			require.Equal(t, want, filter.OnRequestTrailers(headers))
			filter.OnStreamComplete()
			filter.OnDestroy()
		})
	}
	t.Run("chat-completions-decoder", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		configHandle := mocks.NewMockHttpFilterConfigHandle(ctrl)
		configHandle.EXPECT().Log(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		factory, err := sdk.NewHttpFilterFactory(configHandle, "chat-completions-decoder"+deferred.Suffix,
			[]byte(`{"metadata_namespace":"listener"}`))
		require.NoError(t, err)
		handle := mocks.NewMockHttpFilterHandle(ctrl)
		handle.EXPECT().Log(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		handle.EXPECT().GetMostSpecificConfig().Return(nil)
		handle.EXPECT().BufferedRequestBody().Return(fake.NewFakeBodyBuffer(
			[]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))).AnyTimes()
		handle.EXPECT().ReceivedRequestBody().Return(nil).AnyTimes()
		handle.EXPECT().ReceivedBufferedRequestBody().Return(true).AnyTimes()
		handle.EXPECT().SetMetadata("listener", gomock.Any(), gomock.Any()).MinTimes(1)
		require.Equal(t, shared.TrailersStatusContinue,
			factory.Create(handle).OnRequestTrailers(fake.NewFakeHeaderMap(map[string][]string{})))
	})
}

// The loader's alias wraps the factory of the Go plugin that it loads, and the
// plain loader returns that factory as it is.
func TestDeferredGoPluginLoader(t *testing.T) {
	loaded := &countingFactory{}
	loader := &goplugin.GoPluginLoaderConfigFactory{
		LoadPlugin: func(string, string, bool) (shared.HttpFilterConfigFactory, error) {
			return &countingConfigFactory{factory: loaded}, nil
		},
	}
	config := []byte(`{"name":"p","url":"file:///p.so"}`)

	plain, err := loader.Create(nil, config)
	require.NoError(t, err)
	require.Same(t, loaded, plain)

	aliases := deferred.Aliases(map[string]shared.HttpFilterConfigFactory{"goplugin-loader": loader})
	wrapped, err := aliases["goplugin-loader"+deferred.Suffix].Create(nil, config)
	require.NoError(t, err)
	filter := wrapped.Create(nil)
	require.Zero(t, loaded.created)
	filter.OnRequestHeaders(nil, true)
	require.Equal(t, 1, loaded.created)

	require.NotNil(t, sdk.GetHttpFilterConfigFactory("goplugin-loader"+deferred.Suffix))
}

type countingFactory struct {
	shared.EmptyHttpFilterFactory
	created int
}

func (f *countingFactory) Create(shared.HttpFilterHandle) shared.HttpFilter {
	f.created++
	return &shared.EmptyHttpFilter{}
}

type countingConfigFactory struct {
	shared.EmptyHttpFilterConfigFactory
	factory *countingFactory
}

func (f *countingConfigFactory) Create(shared.HttpFilterConfigHandle, []byte) (shared.HttpFilterFactory, error) {
	return f.factory, nil
}
