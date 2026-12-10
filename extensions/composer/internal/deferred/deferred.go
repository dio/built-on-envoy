// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

// Package deferred wraps an HTTP filter config factory so that the plugin's
// filter is created at its first hook and not at filter chain creation.
//
// Envoy creates the filter chain right after the first route lookup. A plugin
// that reads its per-route config in HttpFilterFactory.Create sees that first
// route only, and misses a route change made by an earlier filter. Behind this
// wrapper Create runs when the stream reaches the filter, so the same read sees
// the route at that moment. The plugin itself is not changed and gets the real
// handle.
//
// The wrapper is opt in. Aliases registers it under a second name, and the
// original registration is left as it is.
//
// Two limits. A plugin that does work in Create does it later, and never on a
// stream where no hook runs. A route change made after the filter's first hook
// is not seen, as with Envoy's own filters.
package deferred

import "github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared"

// Suffix is appended to a plugin name to select the deferred form of the plugin.
const Suffix = ".deferred"

// No type here embeds an Empty* type of the SDK. A method that a new SDK adds to
// one of these interfaces must break the build, not fall back to a default.
var (
	_ shared.HttpFilterConfigFactory = (*configFactory)(nil)
	_ shared.HttpFilterFactory       = (*filterFactory)(nil)
	_ shared.HttpFilter              = (*filter)(nil)
)

// Aliases returns the wrapped form of each factory under its name plus Suffix.
func Aliases(factories map[string]shared.HttpFilterConfigFactory) map[string]shared.HttpFilterConfigFactory {
	aliases := make(map[string]shared.HttpFilterConfigFactory, len(factories))
	for name, f := range factories {
		aliases[name+Suffix] = &configFactory{inner: f}
	}
	return aliases
}

type configFactory struct {
	inner shared.HttpFilterConfigFactory
}

func (c *configFactory) Create(handle shared.HttpFilterConfigHandle,
	unparsedConfig []byte,
) (shared.HttpFilterFactory, error) {
	f, err := c.inner.Create(handle, unparsedConfig)
	if err != nil || f == nil {
		return f, err
	}
	return &filterFactory{inner: f}, nil
}

// CreatePerRoute is the plugin's own. The per-route value has the same type with
// and without the wrapper.
func (c *configFactory) CreatePerRoute(unparsedConfig []byte) (any, error) {
	return c.inner.CreatePerRoute(unparsedConfig)
}

type filterFactory struct {
	inner shared.HttpFilterFactory
}

func (f *filterFactory) Create(handle shared.HttpFilterHandle) shared.HttpFilter {
	return &filter{factory: f.inner, handle: handle}
}

func (f *filterFactory) OnDestroy() { f.inner.OnDestroy() }

// filter belongs to one stream on one worker, so it needs no lock.
type filter struct {
	factory shared.HttpFilterFactory
	handle  shared.HttpFilterHandle
	// inner is nil until the first hook, and stays nil if the factory returns nil.
	inner   shared.HttpFilter
	created bool
}

// get creates the plugin's filter on the first call. Every hook that can be the
// first one of a stream goes through it: request headers is not always first. A
// local reply of an earlier filter runs OnLocalReply and the response hooks, and
// a composite filter can start at the request trailers.
func (f *filter) get() shared.HttpFilter {
	if !f.created {
		// Set before the call: a hook that Create triggers finds no filter, as
		// it does while Envoy creates a filter that is not wrapped.
		f.created = true
		f.inner = f.factory.Create(f.handle)
	}
	return f.inner
}

func (f *filter) OnRequestHeaders(headers shared.HeaderMap, endOfStream bool) shared.HeadersStatus {
	if p := f.get(); p != nil {
		return p.OnRequestHeaders(headers, endOfStream)
	}
	return shared.HeadersStatusDefault
}

func (f *filter) OnRequestBody(body shared.BodyBuffer, endOfStream bool) shared.BodyStatus {
	if p := f.get(); p != nil {
		return p.OnRequestBody(body, endOfStream)
	}
	return shared.BodyStatusDefault
}

func (f *filter) OnRequestTrailers(trailers shared.HeaderMap) shared.TrailersStatus {
	if p := f.get(); p != nil {
		return p.OnRequestTrailers(trailers)
	}
	return shared.TrailersStatusDefault
}

func (f *filter) OnResponseHeaders(headers shared.HeaderMap, endOfStream bool) shared.HeadersStatus {
	if p := f.get(); p != nil {
		return p.OnResponseHeaders(headers, endOfStream)
	}
	return shared.HeadersStatusDefault
}

func (f *filter) OnResponseBody(body shared.BodyBuffer, endOfStream bool) shared.BodyStatus {
	if p := f.get(); p != nil {
		return p.OnResponseBody(body, endOfStream)
	}
	return shared.BodyStatusDefault
}

func (f *filter) OnResponseTrailers(trailers shared.HeaderMap) shared.TrailersStatus {
	if p := f.get(); p != nil {
		return p.OnResponseTrailers(trailers)
	}
	return shared.TrailersStatusDefault
}

func (f *filter) OnLocalReply(responseCode uint32, details shared.UnsafeEnvoyBuffer,
	resetImminent bool,
) shared.LocalReplyStatus {
	if p := f.get(); p != nil {
		return p.OnLocalReply(responseCode, details, resetImminent)
	}
	return shared.LocalReplyStatusDefault
}

// OnStreamComplete and OnDestroy never create the plugin's filter. A filter that
// saw no hook has nothing to finish or release.
func (f *filter) OnStreamComplete() {
	if f.inner != nil {
		f.inner.OnStreamComplete()
	}
}

func (f *filter) OnDestroy() {
	if f.inner != nil {
		f.inner.OnDestroy()
	}
}
