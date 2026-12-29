package landing

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	stdB64Regexp = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

	ss2022KeyLen = map[string]int{
		"2022-blake3-aes-128-gcm":       16,
		"2022-blake3-aes-256-gcm":       32,
		"2022-blake3-chacha20-poly1305": 32,
	}
	ssMethods = map[string]bool{
		"2022-blake3-aes-128-gcm":       true,
		"2022-blake3-aes-256-gcm":       true,
		"2022-blake3-chacha20-poly1305": true,
		"aes-128-gcm":                   true,
		"aes-192-gcm":                   true,
		"aes-256-gcm":                   true,
		"chacha20-ietf-poly1305":        true,
		"xchacha20-ietf-poly1305":       true,
		"none":                          true,
	}
)

func normalizeShadowsocks(value map[string]any, server string, port int) (Config, error) {
	methodRaw, err := validateText(value["method"], "Shadowsocks 加密方式", 64, false)
	if err != nil {
		return Config{}, err
	}
	method := strings.ToLower(methodRaw)
	if !ssMethods[method] {
		return Config{}, safeErr("不支持该 Shadowsocks 加密方式")
	}
	passRaw, hasPass := value["password"]
	if !hasPass {
		passRaw = ""
	}
	password, err := validateText(passRaw, "Shadowsocks 密码", 4096, method == "none")
	if err != nil {
		return Config{}, err
	}
	if method == "none" && password != "" {
		return Config{}, safeErr("Shadowsocks none 模式不接受密码")
	}
	if keyLen, is2022 := ss2022KeyLen[method]; is2022 {
		parts := strings.Split(password, ":")
		if len(parts) > 2 {
			return Config{}, safeErr("SS-2022 密钥格式无效")
		}
		for _, part := range parts {
			if part == "" {
				return Config{}, safeErr("SS-2022 密钥格式无效")
			}
		}
		for _, part := range parts {
			if len(part)%4 != 0 || !stdB64Regexp.MatchString(part) {
				return Config{}, safeErr("SS-2022 密钥必须为匹配长度的标准 Base64")
			}
			decoded, decErr := base64.StdEncoding.DecodeString(part)
			if decErr != nil || len(decoded) != keyLen {
				return Config{}, safeErr("SS-2022 密钥必须为匹配长度的标准 Base64")
			}
		}
	}
	return Config{Type: "shadowsocks", Server: server, Port: port, Method: method, Password: password}, nil
}

func parseShadowsocksURI(parts splitParts, q *queryReader) (Config, error) {
	if len(q.values) > 0 {
		for _, spec := range []struct {
			names []string
			def   string
			ok    map[string]bool
		}{
			{[]string{"type", "transport"}, "tcp", map[string]bool{"": true, "tcp": true, "raw": true}},
			{[]string{"security"}, "none", map[string]bool{"": true, "none": true}},
			{[]string{"headerType"}, "none", map[string]bool{"": true, "none": true}},
			{[]string{"udp"}, "", map[string]bool{"": true, "0": true, "1": true, "true": true, "false": true}},
			{[]string{"tfo"}, "", map[string]bool{"": true, "0": true, "false": true}},
		} {
			opt, err := q.option(spec.names, strPtr(spec.def))
			if err != nil {
				return Config{}, err
			}
			if !spec.ok[strings.ToLower(*opt)] {
				return Config{}, safeErr("暂不支持 Shadowsocks 插件或附加查询参数")
			}
		}
		pluginOpt, err := q.option([]string{"plugin"}, strPtr(""))
		if err != nil {
			return Config{}, err
		}
		if *pluginOpt != "" {
			return Config{}, safeErr("暂不支持 Shadowsocks 插件或附加查询参数")
		}
		uotOpt, err := q.option([]string{"uot"}, strPtr("0"))
		if err != nil {
			return Config{}, err
		}
		if *uotOpt != "" {
			if uot, err := parseBoolean(*uotOpt, "uot"); err != nil || uot {
				return Config{}, safeErr("暂不支持 Shadowsocks 插件或附加查询参数")
			}
		}
		if err := q.checkNoUnused("暂不支持 Shadowsocks 插件或附加查询参数"); err != nil {
			return Config{}, err
		}
	}

	var server, method, password string
	var port int
	if !strings.Contains(parts.netloc, "@") {
		unqNetloc, err := unquoteStrict(parts.netloc)
		if err != nil {
			return Config{}, err
		}
		decoded, err := b64DecodeText(unqNetloc, "Shadowsocks 链接")
		if err != nil && strings.HasSuffix(parts.netloc, "/") {
			if unqTrimmed, uErr := unquoteStrict(strings.TrimSuffix(parts.netloc, "/")); uErr == nil {
				if d, dErr := b64DecodeText(unqTrimmed, "Shadowsocks 链接"); dErr == nil {
					decoded, err = d, nil
				}
			}
		}
		if err != nil {
			return Config{}, err
		}
		at := strings.LastIndexByte(decoded, '@')
		if at < 0 {
			return Config{}, safeErr("Shadowsocks 链接缺少服务器地址")
		}
		userinfo, hostport := decoded[:at], decoded[at+1:]
		m, p, hasColon := strings.Cut(userinfo, ":")
		if !hasColon {
			return Config{}, safeErr("Shadowsocks 链接缺少加密方式或密码")
		}
		method, password = m, p
		if strings.ContainsAny(hostport, "@?#") {
			return Config{}, safeErr("Shadowsocks 地址或端口无效")
		}
		cleanHP := strings.TrimSuffix(hostport, "/")
		if strings.Contains(cleanHP, "/") {
			return Config{}, safeErr("Shadowsocks 地址或端口无效")
		}
		h, pNum, hasPort, err := parseHostPort(cleanHP)
		if err != nil || h == "" || !hasPort {
			return Config{}, safeErr("Shadowsocks 地址或端口无效")
		}
		server, port = h, pNum
	} else {
		at := strings.LastIndexByte(parts.netloc, '@')
		rawUserinfo, hostport := parts.netloc[:at], parts.netloc[at+1:]
		h, pNum, hasPort, err := parseHostPort(hostport)
		if err != nil {
			return Config{}, safeErr("Shadowsocks 地址或端口无效")
		}
		if h == "" || !hasPort {
			return Config{}, safeErr("Shadowsocks 链接缺少地址或端口")
		}
		if rawUserinfo == "" {
			return Config{}, safeErr("Shadowsocks 链接缺少认证信息")
		}
		server, port = h, pNum
		if rawMethod, rawPass, hasColon := strings.Cut(rawUserinfo, ":"); hasColon {
			method, err = unquoteStrict(rawMethod)
			if err != nil {
				return Config{}, err
			}
			password, err = unquoteStrict(rawPass)
			if err != nil {
				return Config{}, err
			}
		} else {
			unqUserinfo, err := unquoteStrict(rawUserinfo)
			if err != nil {
				return Config{}, err
			}
			if m, p, ok := strings.Cut(unqUserinfo, ":"); ok {
				method, password = m, p
			} else {
				decoded, err := b64DecodeText(unqUserinfo, "Shadowsocks 认证信息")
				if err != nil {
					return Config{}, err
				}
				m, p, ok := strings.Cut(decoded, ":")
				if !ok {
					return Config{}, safeErr("Shadowsocks 认证信息格式无效")
				}
				method, password = m, p
			}
		}
	}
	return normalizeMap(map[string]any{
		"type":     "shadowsocks",
		"server":   server,
		"port":     port,
		"method":   method,
		"password": password,
	})
}
