// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package deferred_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared"
	"github.com/stretchr/testify/require"

	"github.com/tetratelabs/built-on-envoy/extensions/composer/internal/deferred"
)

// recorder implements all of shared.HttpFilter and returns a value that is not
// the default, so a hook that is not forwarded is visible.
type recorder struct{ calls *[]string }

func (r recorder) add(s string) { *r.calls = append(*r.calls, s) }

func (r recorder) OnRequestHeaders(shared.HeaderMap, bool) shared.HeadersStatus {
	r.add("OnRequestHeaders")
	return shared.HeadersStatusStop
}

func (r recorder) OnRequestBody(shared.BodyBuffer, bool) shared.BodyStatus {
	r.add("OnRequestBody")
	return shared.BodyStatusStopAndBuffer
}

func (r recorder) OnRequestTrailers(shared.HeaderMap) shared.TrailersStatus {
	r.add("OnRequestTrailers")
	return shared.TrailersStatusStop
}

func (r recorder) OnResponseHeaders(shared.HeaderMap, bool) shared.HeadersStatus {
	r.add("OnResponseHeaders")
	return shared.HeadersStatusStop
}

func (r recorder) OnResponseBody(shared.BodyBuffer, bool) shared.BodyStatus {
	r.add("OnResponseBody")
	return shared.BodyStatusStopAndBuffer
}

func (r recorder) OnResponseTrailers(shared.HeaderMap) shared.TrailersStatus {
	r.add("OnResponseTrailers")
	return shared.TrailersStatusStop
}
func (r recorder) OnStreamComplete() { r.add("OnStreamComplete") }
func (r recorder) OnDestroy()        { r.add("OnDestroy") }
func (r recorder) OnLocalReply(uint32, shared.UnsafeEnvoyBuffer, bool) shared.LocalReplyStatus {
	r.add("OnLocalReply")
	return shared.LocalReplyStatusContinueAndResetStream
}

type fakeFactory struct {
	calls   *[]string
	filter  shared.HttpFilter
	onNew   func()
	created int
}

func (f *fakeFactory) Create(shared.HttpFilterHandle) shared.HttpFilter {
	f.created++
	if f.onNew != nil {
		f.onNew()
	}
	return f.filter
}
func (f *fakeFactory) OnDestroy() { *f.calls = append(*f.calls, "factory.OnDestroy") }

type fakeConfigFactory struct {
	factory shared.HttpFilterFactory
	err     error
}

func (f *fakeConfigFactory) Create(shared.HttpFilterConfigHandle, []byte) (shared.HttpFilterFactory, error) {
	return f.factory, f.err
}

func (f *fakeConfigFactory) CreatePerRoute(b []byte) (any, error) {
	return "per-route:" + string(b), f.err
}

func wrap(t *testing.T, ff shared.HttpFilterFactory) shared.HttpFilterFactory {
	t.Helper()
	aliases := deferred.Aliases(map[string]shared.HttpFilterConfigFactory{"p": &fakeConfigFactory{factory: ff}})
	require.Len(t, aliases, 1)
	got, err := aliases["p"+deferred.Suffix].Create(nil, nil)
	require.NoError(t, err)
	return got
}

func newWrapped(t *testing.T) (shared.HttpFilter, *fakeFactory, *[]string) {
	t.Helper()
	calls := &[]string{}
	ff := &fakeFactory{calls: calls, filter: recorder{calls}}
	return wrap(t, ff).Create(nil), ff, calls
}

// call invokes a hook by name with zero arguments and returns its results.
func call(f shared.HttpFilter, name string) []any {
	m := reflect.ValueOf(f).MethodByName(name)
	args := make([]reflect.Value, m.Type().NumIn())
	for i := range args {
		args[i] = reflect.Zero(m.Type().In(i))
	}
	var out []any
	for _, v := range m.Call(args) {
		out = append(out, v.Interface())
	}
	return out
}

func hooks() []string {
	typ := reflect.TypeOf((*shared.HttpFilter)(nil)).Elem()
	var names []string
	for i := range typ.NumMethod() {
		names = append(names, typ.Method(i).Name)
	}
	return names
}

func teardown(name string) bool { return name == "OnStreamComplete" || name == "OnDestroy" }

// Any hook but the two teardown hooks can be the first one of a stream.
func TestEveryHookCreatesAndForwards(t *testing.T) {
	require.Len(t, hooks(), 9, "the SDK changed the HttpFilter hooks: review the wrapper")
	for _, name := range hooks() {
		if teardown(name) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			f, ff, calls := newWrapped(t)
			require.Zero(t, ff.created, "created at chain creation")
			var direct []string
			want := call(recorder{&direct}, name)
			require.Equal(t, want, call(f, name))
			require.Equal(t, []string{name}, *calls)
			require.Equal(t, 1, ff.created)
		})
	}
}

func TestCreateOnceThenForwardAll(t *testing.T) {
	f, ff, calls := newWrapped(t)
	for _, name := range hooks() {
		if !teardown(name) {
			call(f, name)
		}
	}
	call(f, "OnStreamComplete")
	call(f, "OnDestroy")
	require.Equal(t, 1, ff.created)
	require.Len(t, *calls, 9)
	require.Subset(t, *calls, hooks())
}

func TestTeardownNeverCreates(t *testing.T) {
	f, ff, calls := newWrapped(t)
	f.OnStreamComplete()
	f.OnDestroy()
	require.Zero(t, ff.created)
	require.Empty(t, *calls)
}

func TestNilFilterIsCreatedOnceAndPasses(t *testing.T) {
	ff := &fakeFactory{calls: &[]string{}}
	f := wrap(t, ff).Create(nil)
	require.Equal(t, shared.HeadersStatusContinue, f.OnRequestHeaders(nil, true))
	require.Equal(t, shared.BodyStatusContinue, f.OnRequestBody(nil, true))
	require.Equal(t, shared.TrailersStatusContinue, f.OnRequestTrailers(nil))
	require.Equal(t, shared.HeadersStatusContinue, f.OnResponseHeaders(nil, true))
	require.Equal(t, shared.BodyStatusContinue, f.OnResponseBody(nil, true))
	require.Equal(t, shared.TrailersStatusContinue, f.OnResponseTrailers(nil))
	require.Equal(t, shared.LocalReplyStatusContinue, f.OnLocalReply(500, shared.UnsafeEnvoyBuffer{}, false))
	f.OnStreamComplete()
	f.OnDestroy()
	require.Equal(t, 1, ff.created)
}

// A hook that Create itself triggers finds no filter, as with no wrapper.
func TestHookDuringCreateDoesNotRecurse(t *testing.T) {
	calls := &[]string{}
	ff := &fakeFactory{calls: calls, filter: recorder{calls}}
	f := wrap(t, ff).Create(nil)
	ff.onNew = func() { f.OnLocalReply(403, shared.UnsafeEnvoyBuffer{}, false) }
	f.OnRequestHeaders(nil, true)
	require.Equal(t, 1, ff.created)
	require.Equal(t, []string{"OnRequestHeaders"}, *calls)
}

func TestEmptyFilterKeepsItsBehavior(t *testing.T) {
	f := wrap(t, &shared.EmptyHttpFilterFactory{}).Create(nil)
	for _, name := range hooks() {
		require.Equal(t, call(&shared.EmptyHttpFilter{}, name), call(f, name), name)
	}
}

func TestFactoryMethodsForwarded(t *testing.T) {
	calls := &[]string{}
	wrap(t, &fakeFactory{calls: calls}).OnDestroy()
	require.Equal(t, []string{"factory.OnDestroy"}, *calls)

	alias := deferred.Aliases(map[string]shared.HttpFilterConfigFactory{"p": &fakeConfigFactory{}})["p"+deferred.Suffix]
	got, err := alias.CreatePerRoute([]byte("x"))
	require.NoError(t, err)
	require.Equal(t, "per-route:x", got)

	// A nil factory stays nil, and an error is passed on.
	ff, err := alias.Create(nil, nil)
	require.NoError(t, err)
	require.Nil(t, ff)
	boom := errors.New("boom")
	alias = deferred.Aliases(map[string]shared.HttpFilterConfigFactory{"p": &fakeConfigFactory{err: boom}})["p"+deferred.Suffix]
	_, err = alias.Create(nil, nil)
	require.ErrorIs(t, err, boom)
}
