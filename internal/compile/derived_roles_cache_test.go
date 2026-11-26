// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

//go:build !js && !wasm

package compile

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"cel.dev/cel-go/cel"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	effectv1 "github.com/cerbos/cerbos/api/genpb/cerbos/effect/v1"
	policyv1 "github.com/cerbos/cerbos/api/genpb/cerbos/policy/v1"
	runtimev1 "github.com/cerbos/cerbos/api/genpb/cerbos/runtime/v1"
	"github.com/cerbos/cerbos/internal/namer"
	"github.com/cerbos/cerbos/internal/parser"
	"github.com/cerbos/cerbos/internal/policy"
)

func TestDerivedRolesCacheCompilesOnceAcrossImports(t *testing.T) {
	derivedRolesCache.Purge()

	celCalls := instrumentCELCompileCount(t)

	dr := newCacheTestDerivedRoles("cache_count_roles", "request.resource.attr.owner == request.principal.id")

	for i := range 10 {
		rp := newCacheTestResourcePolicy(fmt.Sprintf("cache_count_resource_%d", i), "cache_count_roles")
		rps, err := Compile(newCacheTestCompilationUnit(t, rp, dr), nil)
		require.NoError(t, err)
		require.NotNil(t, cachedTestDerivedRole(t, rps, "owner"))
	}

	require.Equal(t, 1, celCalls(), "identical derived role conditions must be compiled once")
}

func TestDerivedRolesCacheCompilesOnceConcurrently(t *testing.T) {
	derivedRolesCache.Purge()

	celCalls := instrumentCELCompileCount(t)
	dr := newCacheTestDerivedRoles("cache_concurrent_roles", "request.resource.attr.owner == request.principal.id")

	const compilers = 16
	units := make([]*policy.CompilationUnit, compilers)
	for i := range compilers {
		rp := newCacheTestResourcePolicy(fmt.Sprintf("cache_concurrent_resource_%d", i), "cache_concurrent_roles")
		units[i] = newCacheTestCompilationUnit(t, rp, dr)
	}

	var wg sync.WaitGroup
	errs := make(chan error, compilers)
	wg.Add(compilers)
	for i := range compilers {
		go func(unit *policy.CompilationUnit) {
			defer wg.Done()
			_, err := Compile(unit, nil)
			errs <- err
		}(units[i])
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, 1, celCalls())
}

func TestDerivedRolesCacheSharesScopedImports(t *testing.T) {
	derivedRolesCache.Purge()

	celCalls := instrumentCELCompileCount(t)

	dr := newCacheTestDerivedRoles("cache_scoped_roles", "request.resource.attr.owner == request.principal.id")
	root := newScopedCacheTestResourcePolicy("cache_scoped_resource", "", "cache_scoped_roles")
	scoped := newScopedCacheTestResourcePolicy("cache_scoped_resource", "acme", "cache_scoped_roles")

	rps, err := Compile(newCacheTestCompilationUnit(t, scoped, root, dr), nil)
	require.NoError(t, err)
	require.Len(t, rps.GetResourcePolicy().GetPolicies(), 2)
	require.Equal(t, 1, celCalls())

	rootRole := rps.GetResourcePolicy().GetPolicies()[1].GetDerivedRoles()["owner"]
	scopedRole := rps.GetResourcePolicy().GetPolicies()[0].GetDerivedRoles()["owner"]
	require.NotSame(t, rootRole, scopedRole)
}

func TestDerivedRolesCacheReplaysErrors(t *testing.T) {
	derivedRolesCache.Purge()

	celCalls := instrumentCELCompileCount(t)

	dr := newCacheTestDerivedRoles("cache_error_roles", "1 +")

	for i := range 3 {
		rp := newCacheTestResourcePolicy(fmt.Sprintf("cache_error_resource_%d", i), "cache_error_roles")
		_, err := Compile(newCacheTestCompilationUnit(t, rp, dr), nil)
		require.Error(t, err)

		errSet := new(ErrorSet)
		require.ErrorAs(t, err, &errSet)
		require.NotEmpty(t, errSet.CompileErrors)
	}

	require.Equal(t, 1, celCalls(), "error-producing compilation must also be cached")
}

func TestDerivedRolesCacheInvalidatesWhenGenerationChanges(t *testing.T) {
	derivedRolesCache.Purge()

	celCalls := instrumentCELCompileCount(t)

	dr := newCacheTestDerivedRoles("cache_generation_roles", "request.resource.attr.owner == request.principal.id")
	rp := newCacheTestResourcePolicy("cache_generation_resource", "cache_generation_roles")
	cu := newCacheTestCompilationUnit(t, rp, dr)

	first, err := Compile(cu, nil)
	require.NoError(t, err)
	require.Equal(t, "request.resource.attr.owner == request.principal.id", cachedTestDerivedRole(t, first, "owner").GetCondition().GetExpr().GetOriginal())
	require.Equal(t, 1, celCalls())

	dr.GetDerivedRoles().GetDefinitions()[0].GetCondition().GetMatch().Op.(*policyv1.Match_Expr).Expr = "request.resource.attr.owner == \"new-owner\""

	second, err := Compile(cu, nil)
	require.NoError(t, err)
	require.Equal(t, "request.resource.attr.owner == \"new-owner\"", cachedTestDerivedRole(t, second, "owner").GetCondition().GetExpr().GetOriginal())
	require.Equal(t, 2, celCalls())
}

func TestDerivedRolesCacheReturnsMutableCopies(t *testing.T) {
	derivedRolesCache.Purge()

	dr := newCacheTestDerivedRoles("cache_copy_roles", "request.resource.attr.owner == request.principal.id")
	firstRP := newCacheTestResourcePolicy("cache_copy_resource_1", "cache_copy_roles")
	secondRP := newCacheTestResourcePolicy("cache_copy_resource_2", "cache_copy_roles")

	first, err := Compile(newCacheTestCompilationUnit(t, firstRP, dr), nil)
	require.NoError(t, err)

	second, err := Compile(newCacheTestCompilationUnit(t, secondRP, dr), nil)
	require.NoError(t, err)

	firstRole := cachedTestDerivedRole(t, first, "owner")
	secondRole := cachedTestDerivedRole(t, second, "owner")
	require.NotSame(t, firstRole, secondRole)

	firstRole.Name = "mutated"
	firstRole.ParentRoles["employee"] = nil
	firstRole.OriginFqn = "mutated"
	if firstRole.Condition != nil {
		firstRole.Condition.Op = nil
	}

	require.Equal(t, "owner", secondRole.Name)
	require.Contains(t, secondRole.ParentRoles, "employee")
	require.Contains(t, secondRole.OriginFqn, "cache_copy_roles")
	require.NotNil(t, secondRole.Condition)
}

func TestDerivedRolesCachePreservesUsageSideEffects(t *testing.T) {
	derivedRolesCache.Purge()

	celCalls := instrumentCELCompileCount(t)

	constantValue, err := structpb.NewValue(42)
	require.NoError(t, err)

	dr := newCacheTestDerivedRoles("cache_usage_roles", "V.doubled == 84")
	dr.GetDerivedRoles().Constants = &policyv1.Constants{
		Local: map[string]*structpb.Value{"threshold": constantValue},
	}
	dr.GetDerivedRoles().Variables = &policyv1.Variables{
		Local: map[string]string{"doubled": "C.threshold * 2"},
	}

	for i := range 3 {
		rp := newCacheTestResourcePolicy(fmt.Sprintf("cache_usage_resource_%d", i), "cache_usage_roles")
		rps, err := Compile(newCacheTestCompilationUnit(t, rp, dr), nil)
		require.NoError(t, err)

		role := cachedTestDerivedRole(t, rps, "owner")
		require.Contains(t, role.Constants, "threshold")
		require.Len(t, role.OrderedVariables, 1)
		require.Equal(t, "doubled", role.OrderedVariables[0].Name)
	}

	require.Equal(t, 2, celCalls(), "condition and variable expressions compile once")
}

func TestDerivedRolesCacheKeyIncludesScope(t *testing.T) {
	scoped := &moduleCtx{fqn: namer.ResourcePolicyFQN("resource", "v1", "acme")}
	unscoped := &moduleCtx{fqn: namer.ResourcePolicyFQN("resource", "v1", "")}

	require.Equal(t, "acme", newDerivedRolesCacheKey(scoped).scope)
	require.Empty(t, newDerivedRolesCacheKey(unscoped).scope)
	require.NotEqual(t, newDerivedRolesCacheKey(scoped), newDerivedRolesCacheKey(unscoped))
}

func instrumentCELCompileCount(t *testing.T) func() int {
	t.Helper()

	original := celCompile
	var calls atomic.Int64
	celCompile = func(expr string) (*cel.Ast, *cel.Issues) {
		calls.Add(1)
		return original(expr)
	}
	t.Cleanup(func() { celCompile = original })

	return func() int { return int(calls.Load()) }
}

func newCacheTestDerivedRoles(name, expr string) *policyv1.Policy {
	return &policyv1.Policy{
		ApiVersion: "api.cerbos.dev/v1",
		PolicyType: &policyv1.Policy_DerivedRoles{
			DerivedRoles: &policyv1.DerivedRoles{
				Name: name,
				Definitions: []*policyv1.RoleDef{
					{
						Name:        "owner",
						ParentRoles: []string{"employee"},
						Condition: &policyv1.Condition{
							Condition: &policyv1.Condition_Match{
								Match: &policyv1.Match{
									Op: &policyv1.Match_Expr{
										Expr: expr,
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

func newCacheTestResourcePolicy(resource, derivedRolesName string) *policyv1.Policy {
	return newScopedCacheTestResourcePolicy(resource, "", derivedRolesName)
}

func newScopedCacheTestResourcePolicy(resource, scope, derivedRolesName string) *policyv1.Policy {
	return &policyv1.Policy{
		ApiVersion: "api.cerbos.dev/v1",
		PolicyType: &policyv1.Policy_ResourcePolicy{
			ResourcePolicy: &policyv1.ResourcePolicy{
				Resource:           resource,
				Version:            "v1",
				Scope:              scope,
				ImportDerivedRoles: []string{derivedRolesName},
				Rules: []*policyv1.ResourceRule{
					{
						Name:         "read",
						Actions:      []string{"read"},
						Effect:       effectv1.Effect_EFFECT_ALLOW,
						DerivedRoles: []string{"owner"},
					},
				},
			},
		},
	}
}

func newCacheTestCompilationUnit(t *testing.T, main *policyv1.Policy, defs ...*policyv1.Policy) *policy.CompilationUnit {
	t.Helper()

	cu := &policy.CompilationUnit{}
	all := append([]*policyv1.Policy{main}, defs...)
	for _, p := range all {
		id := namer.GenModuleID(p)
		cu.AddDefinition(id, p, parser.NewEmptySourceCtx())
	}
	cu.ModID = namer.GenModuleID(main)

	return cu
}

func cachedTestDerivedRole(t *testing.T, rps *runtimev1.RunnablePolicySet, name string) *runtimev1.RunnableDerivedRole {
	t.Helper()
	require.NotNil(t, rps)

	rp := rps.GetResourcePolicy()
	require.NotNil(t, rp)
	require.NotEmpty(t, rp.GetPolicies())

	role := rp.GetPolicies()[0].GetDerivedRoles()[name]
	require.NotNil(t, role)
	return role
}
