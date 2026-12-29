package landing

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	publicKeyRegexp = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	shortIDRegexp   = regexp.MustCompile(`^[0-9A-Fa-f]*$`)

	allowedFingerprints = map[string]bool{
		"chrome":     true,
		"firefox":    true,
		"edge":       true,
		"safari":     true,
		"ios":        true,
		"android":    true,
		"random":     true,
		"randomized": true,
		"360":        true,
		"qq":         true,
	}
)

func normalizeVLESS(value map[string]any, server string, port int) (Config, error) {
	userUUID, err := parseUUID(value["uuid"])
	if err != nil {
		return Config{}, err
	}
	sniRaw := value["sni"]
	if sniRaw == nil || sniRaw == "" {
		sniRaw = server
	}
	sni, err := validateLandingHost(sniRaw)
	if err != nil {
		return Config{}, err
	}
	key, err := validateText(value["public_key"], "Reality PublicKey", 43, false)
	if err != nil {
		return Config{}, err
	}
	if !publicKeyRegexp.MatchString(key) {
		return Config{}, safeErr("Reality PublicKey 格式无效")
	}
	decodedKey, err := base64.URLEncoding.DecodeString(key + "=")
	if err != nil || len(decodedKey) != 32 {
		return Config{}, safeErr("Reality PublicKey 格式无效")
	}
	shortRaw, ok := value["short_id"]
	if !ok {
		shortRaw = ""
	}
	shortID, err := validateText(shortRaw, "Reality ShortID", 16, true)
	if err != nil {
		return Config{}, err
	}
	if len(shortID)%2 != 0 || !shortIDRegexp.MatchString(shortID) {
		return Config{}, safeErr("Reality ShortID 必须为最多16位的偶数长度十六进制")
	}
	fp := "chrome"
	if fpRaw, ok := value["fingerprint"]; ok {
		s, isStr := fpRaw.(string)
		if !isStr {
			return Config{}, safeErr("不支持此 TLS 指纹")
		}
		fp = s
	}
	if !allowedFingerprints[fp] {
		return Config{}, safeErr("不支持此 TLS 指纹")
	}
	return Config{
		Type:        "vless",
		Server:      server,
		Port:        port,
		UUID:        userUUID,
		SNI:         sni,
		PublicKey:   key,
		ShortID:     strings.ToLower(shortID),
		Fingerprint: fp,
	}, nil
}

func parseVLESSURI(parts splitParts, q *queryReader) (Config, error) {
	hasUserinfo, rawUser, _, hasPass, server, port, err := splitUserinfoHostPort(parts.netloc)
	if err != nil {
		return Config{}, err
	}
	if hasPass {
		return Config{}, safeErr("VLESS 分享链接认证格式无效")
	}
	userUUID := ""
	if hasUserinfo {
		userUUID, err = unquoteStrict(rawUser)
		if err != nil {
			return Config{}, err
		}
	}
	sniOpt, err := q.option([]string{"sni", "serverName", "servername"}, &server)
	if err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"security"}, []string{"reality"}, nil); err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"type", "transport"}, []string{"tcp", "raw", ""}, strPtr("tcp")); err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"flow"}, []string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"}, nil); err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"encryption"}, []string{"none", ""}, strPtr("none")); err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"headerType"}, []string{"none", ""}, strPtr("none")); err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"packetEncoding", "packet_encoding"}, []string{"xudp", ""}, strPtr("xudp")); err != nil {
		return Config{}, err
	}
	for _, emptyOnly := range []string{"host", "path", "alpn", "serviceName", "mode", "authority"} {
		if err := q.requireOption([]string{emptyOnly}, []string{""}, strPtr("")); err != nil {
			return Config{}, err
		}
	}
	insecureOpt, err := q.option([]string{"allow_insecure", "allowInsecure", "insecure"}, strPtr("0"))
	if err != nil {
		return Config{}, err
	}
	if *insecureOpt != "" {
		insecure, err := parseBoolean(*insecureOpt, "allowInsecure")
		if err != nil || insecure {
			return Config{}, safeErr("分享链接的 allowInsecure 不受支持")
		}
	}
	spxOpt, err := q.option([]string{"spx", "spiderX"}, strPtr(""))
	if err != nil {
		return Config{}, err
	}
	if _, err := validateText(*spxOpt, "Reality spx", 256, true); err != nil {
		return Config{}, err
	}
	pbkOpt, err := q.option([]string{"pbk", "publicKey", "public_key"}, nil)
	if err != nil {
		return Config{}, err
	}
	sidOpt, err := q.option([]string{"sid", "shortId", "short_id"}, strPtr(""))
	if err != nil {
		return Config{}, err
	}
	fpOpt, err := q.option([]string{"fp", "fingerprint"}, strPtr("chrome"))
	if err != nil {
		return Config{}, err
	}
	fp := strings.ToLower(*fpOpt)
	if fp == "" {
		fp = "chrome"
	}
	if err := q.checkNoUnused("分享链接包含当前不支持的连接参数，请去掉多余参数或检查协议类型"); err != nil {
		return Config{}, err
	}
	result := map[string]any{
		"type":        "vless",
		"server":      server,
		"port":        port,
		"uuid":        userUUID,
		"sni":         *sniOpt,
		"short_id":    *sidOpt,
		"fingerprint": fp,
	}
	if pbkOpt != nil {
		result["public_key"] = *pbkOpt
	}
	return normalizeMap(result)
}
