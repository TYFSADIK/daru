package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/TYFSADIK/daru/internal/api"
	"github.com/TYFSADIK/daru/internal/auth"
)

// agentAccess gives each agent conversation its own Daru admin session,
// under the "agents" account, which nobody can sign in to with a password.
type agentAccess struct{ am *auth.Manager }

func (a agentAccess) AgentSession(ctx context.Context) (string, error) {
	u, err := a.am.GetUser(ctx, api.AgentUser)
	if err != nil || u == nil {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		// A long random password that is never shown or stored anywhere
		// else: the account is only ever used through sessions made here.
		if u, err = a.am.CreateUser(ctx, api.AgentUser, hex.EncodeToString(b), auth.RoleAdmin, ""); err != nil {
			return "", fmt.Errorf("could not create the agents account: %w", err)
		}
	}
	if u.Disabled {
		return "", fmt.Errorf("the agents account is disabled in Daru, Admin, Users")
	}
	return a.am.NewSession(auth.WithSessionMeta(ctx, auth.SessionMeta{Method: "agent"}), u)
}

func (a agentAccess) RevokeSession(ctx context.Context, token string) error {
	return a.am.Logout(ctx, token)
}
