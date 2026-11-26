// Copyright 2021-2026 Zenauth Ltd.
// SPDX-License-Identifier: Apache-2.0

//go:build !js && !wasm

package compile

import (
	"fmt"
	"strings"

	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"

	runtimev1 "github.com/cerbos/cerbos/api/genpb/cerbos/runtime/v1"
	sourcev1 "github.com/cerbos/cerbos/api/genpb/cerbos/source/v1"
	"github.com/cerbos/cerbos/internal/cache"
	"github.com/cerbos/cerbos/internal/namer"
	"github.com/cerbos/cerbos/internal/policy"
	"github.com/cerbos/cerbos/internal/util"
)

const derivedRolesCacheSize = 1024

type derivedRolesCacheKey struct {
	moduleID   namer.ModuleID
	scope      string
	generation uint64
}

type derivedRolesCacheEntry struct {
	roles map[string]*runtimev1.RunnableDerivedRole
	errs  []*runtimev1.CompileErrors_Err
}

var derivedRolesCache = cache.New[derivedRolesCacheKey, *derivedRolesCacheEntry](
	"compile_derived_roles",
	derivedRolesCacheSize,
)

var derivedRolesCompilationGroup singleflight.Group

func compileDerivedRoles(modCtx *moduleCtx) map[string]*runtimev1.RunnableDerivedRole {
	key := newDerivedRolesCacheKey(modCtx)

	if entry, ok := derivedRolesCache.Get(key); ok {
		replayDerivedRolesErrors(modCtx, entry.errs)
		return cloneDerivedRoles(entry.roles)
	}

	value, _, _ := derivedRolesCompilationGroup.Do(key.cacheKey(), func() (any, error) {
		if entry, ok := derivedRolesCache.Get(key); ok {
			return entry, nil
		}

		compileCtx := modCtx.withIsolatedErrors()
		roles := compileDerivedRolesUncached(compileCtx)
		errs := cloneCompileErrors(compileCtx.errors)
		entry := &derivedRolesCacheEntry{roles: cloneDerivedRoles(roles), errs: errs}
		derivedRolesCache.Set(key, entry)
		return entry, nil
	})

	entry := value.(*derivedRolesCacheEntry) //nolint:forcetypeassert
	replayDerivedRolesErrors(modCtx, entry.errs)

	return cloneDerivedRoles(entry.roles)
}

func (k derivedRolesCacheKey) cacheKey() string {
	return fmt.Sprintf("%s/%s/%d", k.moduleID.String(), k.scope, k.generation)
}

func newDerivedRolesCacheKey(modCtx *moduleCtx) derivedRolesCacheKey {
	moduleID := modCtx.id
	if moduleID == (namer.ModuleID{}) {
		moduleID = namer.GenModuleIDFromFQN(modCtx.fqn)
	}

	return derivedRolesCacheKey{
		moduleID:   moduleID,
		scope:      namer.ScopeFromFQN(modCtx.fqn),
		generation: derivedRolesGeneration(modCtx),
	}
}

func derivedRolesGeneration(modCtx *moduleCtx) uint64 {
	var fingerprint strings.Builder

	fmt.Fprintf(&fingerprint, "compiler-version=%d;", compilerVersion)
	writePolicyFingerprint(&fingerprint, modCtx)

	unitCtx := modCtx.unitCtx
	if unitCtx == nil || unitCtx.unit == nil {
		return util.HashStr(fingerprint.String())
	}

	dr := modCtx.def.GetDerivedRoles()
	for _, imp := range dr.GetConstants().GetImport() {
		writeDependencyFingerprint(&fingerprint, unitCtx, namer.ExportConstantsModuleID(imp), "constants", imp)
	}

	for _, imp := range dr.GetVariables().GetImport() {
		writeDependencyFingerprint(&fingerprint, unitCtx, namer.ExportVariablesModuleID(imp), "variables", imp)
	}

	return util.HashStr(fingerprint.String())
}

func writePolicyFingerprint(fingerprint *strings.Builder, modCtx *moduleCtx) {
	if modCtx == nil || modCtx.def == nil {
		fingerprint.WriteString("policy=<nil>;")
	} else {
		fmt.Fprintf(
			fingerprint,
			"file=%s;policy=%d;",
			modCtx.sourceFile,
			util.HashPB(modCtx.def, policy.IgnoreHashFields),
		)
	}

	if modCtx != nil {
		fmt.Fprintf(fingerprint, "source-context=%d;", sourceContextFingerprint(modCtx.srcCtx.SourceContext))
	}
}

func writeDependencyFingerprint(fingerprint *strings.Builder, unitCtx *unitCtx, id namer.ModuleID, kind, name string) {
	policyDef := unitCtx.unit.Definitions[id]
	if policyDef == nil {
		fmt.Fprintf(fingerprint, "%s-import=%s:missing;", kind, name)
		return
	}

	sourceCtx := unitCtx.unit.SourceContexts[id]
	fmt.Fprintf(
		fingerprint,
		"%s-import=%s:file=%s,policy=%d,source=%d;",
		kind,
		name,
		policy.GetSourceFile(policyDef),
		util.HashPB(policyDef, policy.IgnoreHashFields),
		sourceContextFingerprint(sourceCtx.SourceContext),
	)
}

func sourceContextFingerprint(sourceCtx *sourcev1.SourceContext) uint64 {
	if sourceCtx == nil {
		return 0
	}

	return util.HashPB(sourceCtx, nil)
}

func (mc *moduleCtx) withIsolatedErrors() *moduleCtx {
	isolatedUnitCtx := &unitCtx{unit: mc.unit, errors: newErrorSet()}

	return &moduleCtx{
		unitCtx:    isolatedUnitCtx,
		def:        mc.def,
		srcCtx:     mc.srcCtx,
		fqn:        mc.fqn,
		sourceFile: mc.sourceFile,
		id:         mc.id,
	}
}

func cloneCompileErrors(errSet *ErrorSet) []*runtimev1.CompileErrors_Err {
	if errSet == nil {
		return nil
	}

	compiledErrors := errSet.Errors()
	if compiledErrors == nil {
		return nil
	}

	errs := make([]*runtimev1.CompileErrors_Err, len(compiledErrors.Errors))
	for i, compileErr := range compiledErrors.Errors {
		errs[i] = proto.CloneOf(compileErr)
	}

	return errs
}

func replayDerivedRolesErrors(modCtx *moduleCtx, errs []*runtimev1.CompileErrors_Err) {
	if modCtx == nil || modCtx.errors == nil {
		return
	}

	for _, cachedErr := range errs {
		modCtx.errors.Add(&Error{CompileErrors_Err: proto.CloneOf(cachedErr)})
	}
}

func cloneDerivedRoles(roles map[string]*runtimev1.RunnableDerivedRole) map[string]*runtimev1.RunnableDerivedRole {
	if roles == nil {
		return nil
	}

	cloned := make(map[string]*runtimev1.RunnableDerivedRole, len(roles))
	for name, role := range roles {
		if role == nil {
			cloned[name] = nil
			continue
		}

		cloned[name] = proto.CloneOf(role)
	}

	return cloned
}
