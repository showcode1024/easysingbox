package landing

import "strings"

func normalizeSOCKS(value map[string]any, server string, port int) (Config, error) {
	userRaw, hasUser := value["username"]
	if !hasUser {
		userRaw = ""
	}
	passRaw, hasPass := value["password"]
	if !hasPass {
		passRaw = ""
	}
	username, err := validateText(userRaw, "SOCKS5 用户名", 255, true)
	if err != nil {
		return Config{}, err
	}
	password, err := validateText(passRaw, "SOCKS5 密码", 255, true)
	if err != nil {
		return Config{}, err
	}
	if len(username) > 255 || len(password) > 255 {
		return Config{}, safeErr("SOCKS5 用户名和密码长度不能超过 255 字节")
	}
	if password != "" && username == "" {
		return Config{}, safeErr("SOCKS5 填写密码时必须同时提供用户名")
	}
	cfg := Config{Type: "socks", Server: server, Port: port}
	if username != "" {
		cfg.Username = username
		cfg.Password = password
	}
	return cfg, nil
}

func parseSOCKSURI(parts splitParts, q *queryReader) (Config, error) {
	hasUserinfo, rawUser, rawPass, hasPass, server, port, err := splitUserinfoHostPort(parts.netloc)
	if err != nil {
		return Config{}, err
	}
	if len(q.values) > 0 {
		for _, spec := range []struct {
			names []string
			def   string
			ok    map[string]bool
		}{
			{[]string{"type", "transport"}, "tcp", map[string]bool{"": true, "tcp": true, "raw": true}},
			{[]string{"security"}, "none", map[string]bool{"": true, "none": true}},
			{[]string{"headerType"}, "none", map[string]bool{"": true, "none": true}},
		} {
			opt, err := q.option(spec.names, strPtr(spec.def))
			if err != nil {
				return Config{}, err
			}
			if !spec.ok[strings.ToLower(*opt)] {
				return Config{}, safeErr("SOCKS5 分享链接包含不支持的参数")
			}
		}
		if err := q.checkNoUnused("SOCKS5 分享链接包含不支持的参数"); err != nil {
			return Config{}, err
		}
	}
	username, password := "", ""
	if hasPass && rawUser == "" {
		return Config{}, safeErr("SOCKS5 分享链接缺少用户名")
	} else if hasUserinfo && hasPass {
		username, err = unquoteStrict(rawUser)
		if err != nil {
			return Config{}, err
		}
		password, err = unquoteStrict(rawPass)
		if err != nil {
			return Config{}, err
		}
	} else if hasUserinfo {
		rawUserDec, err := unquoteStrict(rawUser)
		if err != nil {
			return Config{}, err
		}
		if parts.scheme == "socks" {
			if decoded, b64Err := b64DecodeText(rawUserDec, "SOCKS5 认证信息"); b64Err == nil {
				if u, p, ok := strings.Cut(decoded, ":"); ok {
					username, password = u, p
				} else {
					username = rawUserDec
				}
			} else {
				username = rawUserDec
			}
		} else {
			username = rawUserDec
		}
	}
	result := map[string]any{"type": "socks", "server": server, "port": port}
	if username != "" || password != "" {
		result["username"] = username
		result["password"] = password
	}
	return normalizeMap(result)
}
