// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package svc

import (
	"testing"

	"github.com/stretchr/testify/require"

	requestv1 "github.com/cerbos/cerbos/api/genpb/cerbos/request/v1"
)

func TestExtractRequestFieldsForPlayground(t *testing.T) {
	const playgroundID = "test-playground"

	testCases := []struct {
		name   string
		method string
		req    any
	}{
		{
			name:   "validate",
			method: "/cerbos.svc.v1.CerbosPlaygroundService/PlaygroundValidate",
			req:    &requestv1.PlaygroundValidateRequest{PlaygroundId: playgroundID},
		},
		{
			name:   "test",
			method: "/cerbos.svc.v1.CerbosPlaygroundService/PlaygroundTest",
			req:    &requestv1.PlaygroundTestRequest{PlaygroundId: playgroundID},
		},
		{
			name:   "evaluate",
			method: "/cerbos.svc.v1.CerbosPlaygroundService/PlaygroundEvaluate",
			req:    &requestv1.PlaygroundEvaluateRequest{PlaygroundId: playgroundID},
		},
		{
			name:   "proxy",
			method: "/cerbos.svc.v1.CerbosPlaygroundService/PlaygroundProxy",
			req:    &requestv1.PlaygroundProxyRequest{PlaygroundId: playgroundID},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fields := ExtractRequestFields(tc.method, tc.req)
			require.Equal(t, map[string]any{
				metaTagKey: map[string]string{playgroundIDTagKey: playgroundID},
			}, fields)
		})
	}
}
