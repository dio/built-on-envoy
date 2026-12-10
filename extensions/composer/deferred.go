// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

//go:build !lite

package composer

import (
	sdk "github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared"

	anthropicdecoder "github.com/tetratelabs/built-on-envoy/extensions/composer/anthropic-decoder"
	azurecontentsafety "github.com/tetratelabs/built-on-envoy/extensions/composer/azure-content-safety"
	bedrockguardrails "github.com/tetratelabs/built-on-envoy/extensions/composer/bedrock-guardrails"
	cedar "github.com/tetratelabs/built-on-envoy/extensions/composer/cedar"
	chatcompletionsdecoder "github.com/tetratelabs/built-on-envoy/extensions/composer/chat-completions-decoder"
	clusterrouter "github.com/tetratelabs/built-on-envoy/extensions/composer/cluster-router"
	faultinjection "github.com/tetratelabs/built-on-envoy/extensions/composer/dynamic-fault-injection"
	example "github.com/tetratelabs/built-on-envoy/extensions/composer/example"
	fileserver "github.com/tetratelabs/built-on-envoy/extensions/composer/file-server"
	"github.com/tetratelabs/built-on-envoy/extensions/composer/internal/deferred"
	jwedecrypt "github.com/tetratelabs/built-on-envoy/extensions/composer/jwe-decrypt"
	llmproxy "github.com/tetratelabs/built-on-envoy/extensions/composer/llm-proxy"
	mcpopenapi "github.com/tetratelabs/built-on-envoy/extensions/composer/mcp-openapi"
	opa "github.com/tetratelabs/built-on-envoy/extensions/composer/opa"
	openapivalidator "github.com/tetratelabs/built-on-envoy/extensions/composer/openapi-validator"
	openfga "github.com/tetratelabs/built-on-envoy/extensions/composer/openfga"
	saml "github.com/tetratelabs/built-on-envoy/extensions/composer/saml"
	tokenexchange "github.com/tetratelabs/built-on-envoy/extensions/composer/token-exchange"
	waf "github.com/tetratelabs/built-on-envoy/extensions/composer/waf"
)

// Register "<name>.deferred" for every built-in plugin. The names without the
// suffix are the registrations of the embedded packages and are not changed.
// A plugin added to plugins.go must be added here too. A test checks it.
func init() {
	for _, factories := range []map[string]shared.HttpFilterConfigFactory{
		anthropicdecoder.WellKnownHttpFilterConfigFactories(),
		azurecontentsafety.WellKnownHttpFilterConfigFactories(),
		bedrockguardrails.WellKnownHttpFilterConfigFactories(),
		cedar.WellKnownHttpFilterConfigFactories(),
		chatcompletionsdecoder.WellKnownHttpFilterConfigFactories(),
		clusterrouter.WellKnownHttpFilterConfigFactories(),
		faultinjection.WellKnownHttpFilterConfigFactories(),
		example.WellKnownHttpFilterConfigFactories(),
		fileserver.WellKnownHttpFilterConfigFactories(),
		jwedecrypt.WellKnownHttpFilterConfigFactories(),
		llmproxy.WellKnownHttpFilterConfigFactories(),
		mcpopenapi.WellKnownHttpFilterConfigFactories(),
		opa.WellKnownHttpFilterConfigFactories(),
		openapivalidator.WellKnownHttpFilterConfigFactories(),
		openfga.WellKnownHttpFilterConfigFactories(),
		saml.WellKnownHttpFilterConfigFactories(),
		tokenexchange.WellKnownHttpFilterConfigFactories(),
		waf.WellKnownHttpFilterConfigFactories(),
	} {
		sdk.RegisterHttpFilterConfigFactories(deferred.Aliases(factories))
	}
}
