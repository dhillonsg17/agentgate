// Package identity ties an agent action to who and what performed it: the
// human the agent acts for, the machine it runs on, and the agent session.
//
// Each party is a Principal shaped like a set of OIDC claims (iss, sub, plus
// attributes), so an identity provider can replace the local resolver
// without changing the audit schema. The model mirrors OAuth token exchange
// (RFC 8693): the agent is the *actor*, acting on behalf of the human
// *subject*.
package identity

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"
)

// Principal is one identified party.
type Principal struct {
	// Issuer says who asserted this identity. Local resolvers use "local:*"
	// issuers, meaning self-asserted and unverified. An IdP would use its
	// issuer URL, e.g. https://acme.okta.com.
	Issuer string `json:"iss"`
	// Subject is the stable identifier within the issuer: an email, a
	// hostname, an IdP subject id, a session id.
	Subject string `json:"sub"`
	// Verified is true only when the claim was cryptographically checked
	// (e.g. a signed IdP token). Nothing local sets it.
	Verified bool `json:"verified"`
	// Attributes carries extra claims: os_user, uid, groups, ...
	Attributes map[string]string `json:"attrs,omitempty"`
}

// Identity is the full attribution for one action.
type Identity struct {
	Human   Principal `json:"human"`   // on whose behalf
	Machine Principal `json:"machine"` // where
	Agent   Principal `json:"agent"`   // which agent session acted
}

// Request is what a resolver gets to work with.
type Request struct {
	Agent      string // e.g. claude-code
	SessionID  string
	SubagentID string
	CWD        string // git identity can differ per repository
}

// Resolver produces an identity. Implementations should return a partial
// identity rather than fail: an action with an incomplete identity is still
// worth auditing.
type Resolver interface {
	Resolve(context.Context, Request) Identity
}

// Local resolves identity from the machine itself: git config for the human,
// the OS account and hostname for the machine.
type Local struct {
	// GitEmail looks up user.email for a directory. Defaults to running git.
	GitEmail func(ctx context.Context, dir string) string
}

// Resolve implements Resolver.
func (l Local) Resolve(ctx context.Context, r Request) Identity {
	gitEmail := l.GitEmail
	if gitEmail == nil {
		gitEmail = gitConfigEmail
	}

	human := Principal{Issuer: "local:os", Attributes: map[string]string{}}
	if u, err := user.Current(); err == nil {
		human.Subject = u.Username
		human.Attributes["os_user"] = u.Username
		human.Attributes["uid"] = u.Uid
		if u.Name != "" {
			human.Attributes["name"] = u.Name
		}
	}
	// Prefer the git email: it is what ends up on commits, and it is the
	// identifier an IdP is most likely to share.
	if email := gitEmail(ctx, r.CWD); email != "" {
		human.Issuer = "local:git-config"
		human.Subject = email
		human.Attributes["email"] = email
	}

	machine := Principal{Issuer: "local:os", Attributes: map[string]string{
		"os":   runtime.GOOS,
		"arch": runtime.GOARCH,
	}}
	machine.Subject, _ = os.Hostname()

	agent := Principal{Issuer: "agent:" + r.Agent, Subject: r.SessionID}
	if r.SubagentID != "" {
		agent.Attributes = map[string]string{"subagent_id": r.SubagentID}
	}
	return Identity{Human: human, Machine: machine, Agent: agent}
}

// gitConfigEmail returns user.email as git resolves it in dir (repo config,
// then global), or "" if git or the setting is missing. It costs a process
// spawn (~8ms), which is why identities are cached per session.
func gitConfigEmail(ctx context.Context, dir string) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	args := []string{"config", "--get", "user.email"}
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil && dir != "" {
		// Not a repository, or cwd vanished: fall back to global config.
		out, err = exec.CommandContext(ctx, "git", "config", "--global", "--get", "user.email").Output()
	}
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
