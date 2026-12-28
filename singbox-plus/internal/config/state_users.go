package config

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

// UserInput holds fields for creating or updating a local user.
type UserInput struct {
	Name         string `json:"name"`
	UUID         string `json:"uuid"`
	TUICPass     string `json:"tuic_pass"`
	SS2022Pass   string `json:"ss2022_pass"`
	SnellUserKey string `json:"snell_userkey"`
	Reset        bool   `json:"reset"`
}

func requireStandaloneUsers(st object) error {
	if st["management"] != nil {
		return errors.New("托管用户仅可通过中控修改")
	}
	return nil
}

// UserAdd adds a standalone user and applies config.
func (o StateOps) UserAdd(ctx context.Context, in UserInput) (object, error) {
	unlock, err := o.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return nil, err
	}
	if err := requireStandaloneUsers(st); err != nil {
		return nil, err
	}
	if in.UUID == "" {
		in.UUID, err = randomUUID()
		if err != nil {
			return nil, err
		}
	}
	if in.TUICPass == "" {
		in.TUICPass, err = randomHex(16)
		if err != nil {
			return nil, err
		}
	}
	if in.SS2022Pass == "" {
		in.SS2022Pass, err = randomSS2022Key()
		if err != nil {
			return nil, err
		}
	}
	if in.SnellUserKey == "" {
		in.SnellUserKey, err = randomSnellKey()
		if err != nil {
			return nil, err
		}
	}
	user := object{
		"name":          in.Name,
		"uuid":          strings.ToLower(in.UUID),
		"tuic_pass":     in.TUICPass,
		"ss2022_pass":   in.SS2022Pass,
		"snell_userkey": in.SnellUserKey,
		"enabled":       true,
	}
	users, _ := st["users"].([]any)
	nextUsers := append(append([]any{}, users...), user)
	if err := schema.ValidateUsers(nextUsers, false); err != nil {
		return nil, err
	}
	st["users"] = nextUsers
	if err := o.commit(ctx, st, true); err != nil {
		return nil, err
	}
	return user, nil
}

// UserEdit modifies a standalone user by 1-based index and applies config.
func (o StateOps) UserEdit(ctx context.Context, index int, in UserInput) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	if err := requireStandaloneUsers(st); err != nil {
		return err
	}
	users := records(st, "users")
	if index < 1 || index > len(users) {
		return fmt.Errorf("用户序号无效: %d", index)
	}
	u := users[index-1]
	if in.Name != "" {
		u["name"] = in.Name
	}
	if in.Reset {
		u["uuid"], _ = randomUUID()
		u["tuic_pass"], _ = randomHex(16)
		u["ss2022_pass"], _ = randomSS2022Key()
		u["snell_userkey"], _ = randomSnellKey()
	} else {
		if in.UUID != "" {
			u["uuid"] = strings.ToLower(in.UUID)
		}
		if in.TUICPass != "" {
			u["tuic_pass"] = in.TUICPass
		}
		if in.SS2022Pass != "" {
			u["ss2022_pass"] = in.SS2022Pass
		}
		if in.SnellUserKey != "" {
			u["snell_userkey"] = in.SnellUserKey
		}
	}
	raw := make([]any, len(users))
	for i, item := range users {
		raw[i] = item
	}
	if err := schema.ValidateUsers(raw, false); err != nil {
		return err
	}
	st["users"] = raw
	return o.commit(ctx, st, true)
}

// UserDel removes a standalone user by 1-based index and applies config.
func (o StateOps) UserDel(ctx context.Context, index int) error {
	unlock, err := o.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := o.read()
	if err != nil {
		return err
	}
	if err := requireStandaloneUsers(st); err != nil {
		return err
	}
	users := records(st, "users")
	if index < 1 || index > len(users) {
		return fmt.Errorf("用户序号无效: %d", index)
	}
	kept := make([]any, 0, len(users)-1)
	for i, u := range users {
		if i != index-1 {
			kept = append(kept, u)
		}
	}
	st["users"] = kept
	return o.commit(ctx, st, true)
}
