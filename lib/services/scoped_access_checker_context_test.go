/*
 * Teleport
 * Copyright (C) 2026  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package services

import (
	"context"
	"testing"

	"github.com/gravitational/trace"
	"github.com/stretchr/testify/require"

	scopesv1 "github.com/gravitational/teleport/api/gen/proto/go/teleport/scopes/v1"
	"github.com/gravitational/teleport/api/types"
)

// newAgentPinCheckerContext is a test helper that builds a ScopedAccessCheckerContext for an agent pin
// using an allow-all role set.
func newAgentPinCheckerContext(t *testing.T, pin *scopesv1.AgentPin) *ScopedAccessCheckerContext {
	t.Helper()
	roleSet, err := RoleSetFromSpec("test-role", types.RoleSpecV6{
		Allow: types.RoleConditions{
			Rules: []types.Rule{types.NewRule(types.Wildcard, RW())},
		},
	})
	require.NoError(t, err)
	checker := NewAccessCheckerWithRoleSet(&AccessInfo{}, "local-cluster", roleSet)
	ctx, err := NewScopedAccessCheckerContextForAgentPin(pin, checker)
	require.NoError(t, err)
	return ctx
}

// TestScopedAccessCheckerContextAgentPin covers the agent-pin mode of ScopedAccessCheckerContext.
func TestScopedAccessCheckerContextAgentPin(t *testing.T) {
	t.Parallel()

	const pinScope = "/test/scope"

	// t.Run groups below are intentionally structured to mirror the sections in the task description.

	t.Run("constructor rejects nil pin", func(t *testing.T) {
		t.Parallel()
		roleSet, err := RoleSetFromSpec("test-role", types.RoleSpecV6{
			Allow: types.RoleConditions{
				Rules: []types.Rule{types.NewRule(types.Wildcard, RW())},
			},
		})
		require.NoError(t, err)
		checker := NewAccessCheckerWithRoleSet(&AccessInfo{}, "local-cluster", roleSet)

		_, err = NewScopedAccessCheckerContextForAgentPin(nil, checker)
		require.Error(t, err)
		require.True(t, trace.IsBadParameter(err))
	})

	t.Run("constructor rejects nil checker", func(t *testing.T) {
		t.Parallel()
		pin := &scopesv1.AgentPin{
			Scope:      pinScope,
			SystemRole: string(types.RoleNode),
		}

		_, err := NewScopedAccessCheckerContextForAgentPin(pin, nil)
		require.Error(t, err)
		require.True(t, trace.IsBadParameter(err))
	})

	t.Run("successful construction and accessors", func(t *testing.T) {
		t.Parallel()
		pin := &scopesv1.AgentPin{
			Scope:      pinScope,
			SystemRole: string(types.RoleNode),
		}

		checkerCtx := newAgentPinCheckerContext(t, pin)

		// AgentScopePin returns the pin.
		gotPin, ok := checkerCtx.AgentScopePin()
		require.True(t, ok, "AgentScopePin should return true for agent pin context")
		require.Equal(t, pin, gotPin)

		// ScopePin returns (nil, false) for agent pin identities.
		scopePin, ok := checkerCtx.ScopePin()
		require.False(t, ok, "ScopePin should return false for agent pin context")
		require.Nil(t, scopePin)

		// Traits returns nil for agent pin identities.
		require.Nil(t, checkerCtx.Traits(), "Traits should be nil for agent pin context")

		// isAgentScopePin is true (tested indirectly: AgentScopePin returns the pin and ScopePin returns false).
		require.True(t, checkerCtx.isAgentScopePin(), "isAgentScopePin should be true")
		require.False(t, checkerCtx.isUserScopePin(), "isUserScopePin should be false for agent pin context")
	})

	t.Run("Decision at pin scope allows access", func(t *testing.T) {
		t.Parallel()
		pin := &scopesv1.AgentPin{
			Scope:      pinScope,
			SystemRole: string(types.RoleNode),
		}
		checkerCtx := newAgentPinCheckerContext(t, pin)

		called := false
		err := checkerCtx.Decision(context.Background(), pinScope, func(c *ScopedAccessChecker) error {
			called = true
			return c.CheckAccessToRules(&Context{}, types.KindNode, types.VerbRead)
		})
		require.NoError(t, err, "Decision at pin scope should succeed")
		require.True(t, called, "fn should have been called")
	})

	t.Run("Decision at child of pin scope allows access", func(t *testing.T) {
		t.Parallel()
		pin := &scopesv1.AgentPin{
			Scope:      pinScope,
			SystemRole: string(types.RoleNode),
		}
		checkerCtx := newAgentPinCheckerContext(t, pin)

		childScope := pinScope + "/child"
		called := false
		err := checkerCtx.Decision(context.Background(), childScope, func(c *ScopedAccessChecker) error {
			called = true
			return c.CheckAccessToRules(&Context{}, types.KindNode, types.VerbRead)
		})
		require.NoError(t, err, "Decision at child scope should succeed")
		require.True(t, called, "fn should have been called for child scope")
	})

	t.Run("Decision at root scope is denied when pin is non-root", func(t *testing.T) {
		t.Parallel()
		pin := &scopesv1.AgentPin{
			Scope:      pinScope,
			SystemRole: string(types.RoleNode),
		}
		checkerCtx := newAgentPinCheckerContext(t, pin)

		called := false
		err := checkerCtx.Decision(context.Background(), "/", func(c *ScopedAccessChecker) error {
			called = true
			return nil
		})
		require.Error(t, err, "Decision at root scope should be denied when pin is non-root")
		require.True(t, trace.IsAccessDenied(err))
		require.False(t, called, "fn should NOT have been called when pin excludes the scope")
	})

	t.Run("RiskyUnpinnedDecision at root scope bypasses pin enforcement", func(t *testing.T) {
		t.Parallel()
		pin := &scopesv1.AgentPin{
			Scope:      pinScope,
			SystemRole: string(types.RoleNode),
		}
		checkerCtx := newAgentPinCheckerContext(t, pin)

		called := false
		err := checkerCtx.RiskyUnpinnedDecision(context.Background(), "/", func(c *ScopedAccessChecker) error {
			called = true
			return c.CheckAccessToRules(&Context{}, types.KindNode, types.VerbRead)
		})
		require.NoError(t, err, "RiskyUnpinnedDecision should bypass pin enforcement and succeed")
		require.True(t, called, "fn should have been called when pin enforcement is bypassed")
	})

	t.Run("riskyEnumerateScopedCheckers panics for agent pin context", func(t *testing.T) {
		t.Parallel()
		pin := &scopesv1.AgentPin{
			Scope:      pinScope,
			SystemRole: string(types.RoleNode),
		}
		checkerCtx := newAgentPinCheckerContext(t, pin)

		require.Panics(t, func() {
			// Drain the stream to trigger the panic.
			for range checkerCtx.riskyEnumerateScopedCheckers(context.Background()) {
			}
		}, "riskyEnumerateScopedCheckers should panic for agent pin contexts")
	})
}
