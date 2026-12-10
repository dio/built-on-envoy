// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

//go:build !lite

package composer_test

import (
	sdk "github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared"
)

func init() {
	wrapFirstHookFactory = func(name string, _ shared.HttpFilterConfigFactory) shared.HttpFilterConfigFactory {
		return sdk.GetHttpFilterConfigFactory(name + ".deferred")
	}
}
