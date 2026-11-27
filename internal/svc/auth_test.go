// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

package svc

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	requestv1 "github.com/cerbos/cerbos/api/genpb/cerbos/request/v1"
)

func TestBasicAuth(t *testing.T) {
	passwordHash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	require.NoError(t, err)

	auth := NewBasicAuth("test-user", passwordHash)

	encode := func(value string) string {
		return base64.StdEncoding.EncodeToString([]byte(value))
	}

	testCases := []struct {
		name    string
		ctx     context.Context
		wantErr bool
	}{
		{
			name:    "missing metadata",
			ctx:     t.Context(),
			wantErr: true,
		},
		{
			name: "missing authorization",
			ctx: metadata.NewIncomingContext(t.Context(), metadata.Pairs(
				"x-test", "value",
			)),
			wantErr: true,
		},
		{
			name: "unsupported authentication method",
			ctx: metadata.NewIncomingContext(t.Context(), metadata.Pairs(
				"authorization", "Bearer token",
			)),
			wantErr: true,
		},
		{
			name: "invalid base64",
			ctx: metadata.NewIncomingContext(t.Context(), metadata.Pairs(
				"authorization", "Basic !!!",
			)),
			wantErr: true,
		},
		{
			name: "invalid credentials",
			ctx: metadata.NewIncomingContext(t.Context(), metadata.Pairs(
				"authorization", "Basic "+encode("test-user"),
			)),
			wantErr: true,
		},
		{
			name: "incorrect username",
			ctx: metadata.NewIncomingContext(t.Context(), metadata.Pairs(
				"authorization", "Basic "+encode("other-user:test-password"),
			)),
			wantErr: true,
		},
		{
			name: "incorrect password",
			ctx: metadata.NewIncomingContext(t.Context(), metadata.Pairs(
				"authorization", "Basic "+encode("test-user:wrong-password"),
			)),
			wantErr: true,
		},
		{
			name: "valid credentials",
			ctx: metadata.NewIncomingContext(t.Context(), metadata.Pairs(
				"authorization", "Basic "+encode("test-user:test-password"),
			)),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.Check(tc.ctx)
			if tc.wantErr {
				require.Equal(t, codes.Unauthenticated, status.Code(err))
			} else {
				require.NoError(t, err)
			}
		})
	}

	t.Run("not configured", func(t *testing.T) {
		require.Equal(t, codes.Unauthenticated, status.Code((&BasicAuth{}).Check(t.Context())))
	})
}

func TestPlaygroundRequiresAuthentication(t *testing.T) {
	passwordHash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	require.NoError(t, err)

	playgroundSvc := NewCerbosPlaygroundServiceWithAuth(RequestLimits{}, NewBasicAuth("test-user", passwordHash))

	testCases := []struct {
		name string
		call func() error
	}{
		{
			name: "validate",
			call: func() error {
				_, err := playgroundSvc.PlaygroundValidate(t.Context(), &requestv1.PlaygroundValidateRequest{})
				return err
			},
		},
		{
			name: "test",
			call: func() error {
				_, err := playgroundSvc.PlaygroundTest(t.Context(), &requestv1.PlaygroundTestRequest{})
				return err
			},
		},
		{
			name: "evaluate",
			call: func() error {
				_, err := playgroundSvc.PlaygroundEvaluate(t.Context(), &requestv1.PlaygroundEvaluateRequest{})
				return err
			},
		},
		{
			name: "proxy",
			call: func() error {
				_, err := playgroundSvc.PlaygroundProxy(t.Context(), &requestv1.PlaygroundProxyRequest{})
				return err
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, codes.Unauthenticated, status.Code(tc.call()))
		})
	}
}

func TestAdminAndPlaygroundUseTheSameAuthentication(t *testing.T) {
	passwordHash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	require.NoError(t, err)

	auth := NewBasicAuth("test-user", passwordHash)
	adminSvc := NewCerbosAdminServiceWithAuth(nil, nil, nil, auth)
	playgroundSvc := NewCerbosPlaygroundServiceWithAuth(RequestLimits{}, auth)

	_, adminErr := adminSvc.AddOrUpdatePolicy(t.Context(), &requestv1.AddOrUpdatePolicyRequest{})
	_, playgroundErr := playgroundSvc.PlaygroundValidate(t.Context(), &requestv1.PlaygroundValidateRequest{})

	require.Equal(t, codes.Unauthenticated, status.Code(adminErr))
	require.Equal(t, codes.Unauthenticated, status.Code(playgroundErr))
	require.Equal(t, status.Convert(adminErr).Message(), status.Convert(playgroundErr).Message())
}
