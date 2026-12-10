// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package composer

import (
	sdk "github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go"

	goplugin "github.com/tetratelabs/built-on-envoy/extensions/composer/goplugin-loader"
	"github.com/tetratelabs/built-on-envoy/extensions/composer/internal/deferred"
)

// Register "goplugin-loader.deferred". Every Go plugin that it loads is behind
// the wrapper. The lite build has this one only.
func init() {
	sdk.RegisterHttpFilterConfigFactories(deferred.Aliases(goplugin.WellKnownHttpFilterConfigFactories()))
}
