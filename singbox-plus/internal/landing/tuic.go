package landing

import (
	"strings"
	"unicode"
)

var (
	allowedCongestion = map[string]bool{
		"bbr":      true,
		"cubic":    true,
		"new_reno": true,
	}
	allowedUDPRelayMode = map[string]bool{
		"native": true,
		"quic":   true,
	}
)

func normalizeTUIC(value map[string]any, server string, port int) (Config, error) {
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
	password, err := validateText(value["password"], "TUIC 密码", 4096, false)
	if err != nil {
		return Config{}, err
	}
	cc := "bbr"
	if ccRaw, ok := value["congestion_control"]; ok {
		s, isStr := ccRaw.(string)
		if !isStr {
			return Config{}, safeErr("拥塞控制仅支持 bbr/cubic/new_reno")
		}
		cc = s
	}
	if !allowedCongestion[cc] {
		return Config{}, safeErr("拥塞控制仅支持 bbr/cubic/new_reno")
	}
	alpnList := []string{"h3"}
	if alpnRaw, hasALPN := value["alpn"]; hasALPN {
		switch items := alpnRaw.(type) {
		case []any:
			if len(items) < 1 || len(items) > 16 {
				return Config{}, safeErr("ALPN 格式无效")
			}
			alpnList = make([]string, 0, len(items))
			for _, item := range items {
				s, err := validateALPNItem(item)
				if err != nil {
					return Config{}, err
				}
				alpnList = append(alpnList, s)
			}
		case []string:
			if len(items) < 1 || len(items) > 16 {
				return Config{}, safeErr("ALPN 格式无效")
			}
			alpnList = make([]string, 0, len(items))
			for _, item := range items {
				s, err := validateALPNItem(item)
				if err != nil {
					return Config{}, err
				}
				alpnList = append(alpnList, s)
			}
		default:
			return Config{}, safeErr("ALPN 格式无效")
		}
	}
	streamRaw, hasStream := value["udp_over_stream"]
	if !hasStream {
		streamRaw = false
	}
	stream, err := parseBoolean(streamRaw, "udp_over_stream")
	if err != nil {
		return Config{}, err
	}
	modeRaw, hasMode := value["udp_relay_mode"]
	mode := "native"
	if hasMode {
		s, isStr := modeRaw.(string)
		if !isStr {
			return Config{}, safeErr("UDP 转发仅支持 native/quic")
		}
		mode = s
	}
	if !allowedUDPRelayMode[mode] {
		return Config{}, safeErr("UDP 转发仅支持 native/quic")
	}
	if stream && hasMode {
		return Config{}, safeErr("udp_over_stream 与 udp_relay_mode 不能同时指定")
	}
	insecureRaw, hasInsecure := value["insecure"]
	if !hasInsecure {
		insecureRaw = false
	}
	insecure, err := parseBoolean(insecureRaw, "insecure")
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Type:              "tuic",
		Server:            server,
		Port:              port,
		UUID:              userUUID,
		SNI:               sni,
		Password:          password,
		CongestionControl: cc,
		ALPN:              alpnList,
		Insecure:          insecure,
		UDPOverStream:     stream,
	}
	if !stream {
		cfg.UDPRelayMode = mode
	}
	return cfg, nil
}

func validateALPNItem(v any) (string, error) {
	s, err := validateText(v, "ALPN", 64, false)
	if err != nil {
		return "", err
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			return "", safeErr("ALPN 不能含空白")
		}
	}
	return s, nil
}

func parseTUICURI(parts splitParts, q *queryReader) (Config, error) {
	hasUserinfo, rawUser, rawPass, hasPass, server, port, err := splitUserinfoHostPort(parts.netloc)
	if err != nil {
		return Config{}, err
	}
	userUUID := ""
	if hasUserinfo {
		userUUID, err = unquoteStrict(rawUser)
		if err != nil {
			return Config{}, err
		}
	}
	tuicPass := ""
	if hasPass {
		tuicPass, err = unquoteStrict(rawPass)
		if err != nil {
			return Config{}, err
		}
	}
	sniOpt, err := q.option([]string{"sni", "serverName", "servername"}, &server)
	if err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"version", "v"}, []string{"5", ""}, strPtr("5")); err != nil {
		return Config{}, err
	}
	ccOpt, err := q.option([]string{"congestion_control", "congestion-controller", "congestion-control", "congestionControl"}, strPtr("bbr"))
	if err != nil {
		return Config{}, err
	}
	cc := strings.ToLower(*ccOpt)
	if cc == "" {
		cc = "bbr"
	}
	insecureOpt, err := q.option([]string{"allow_insecure", "allowInsecure", "insecure", "skip-cert-verify", "skip_cert_verify"}, strPtr("0"))
	if err != nil {
		return Config{}, err
	}
	insecureVal := *insecureOpt
	if insecureVal == "" {
		insecureVal = "0"
	}
	alpnOpt, err := q.option([]string{"alpn"}, strPtr("h3"))
	if err != nil {
		return Config{}, err
	}
	alpnVal := *alpnOpt
	if alpnVal == "" {
		alpnVal = "h3"
	}
	disableSNIOpt, err := q.option([]string{"disable_sni", "disable-sni", "disableSni", "disableSNI"}, strPtr("0"))
	if err != nil {
		return Config{}, err
	}
	disableSNIVal := *disableSNIOpt
	if disableSNIVal == "" {
		disableSNIVal = "0"
	}
	if disableSNI, err := parseBoolean(disableSNIVal, "disable_sni"); err != nil {
		return Config{}, err
	} else if disableSNI {
		return Config{}, safeErr("不支持 disable_sni=1，请使用 SNI")
	}
	zeroRTTOpt, err := q.option([]string{"zero_rtt_handshake", "zero-rtt-handshake", "zeroRttHandshake", "zeroRTTHandshake", "reduce_rtt", "reduce-rtt", "reduceRtt"}, strPtr("0"))
	if err != nil {
		return Config{}, err
	}
	zeroRTTVal := *zeroRTTOpt
	if zeroRTTVal == "" {
		zeroRTTVal = "0"
	}
	if zeroRTT, err := parseBoolean(zeroRTTVal, "zero_rtt_handshake"); err != nil {
		return Config{}, err
	} else if zeroRTT {
		return Config{}, safeErr("不支持启用 0-RTT")
	}
	streamOpt, err := q.option([]string{"udp_over_stream", "udp-over-stream", "udpOverStream"}, strPtr("0"))
	if err != nil {
		return Config{}, err
	}
	streamVal := *streamOpt
	if streamVal == "" {
		streamVal = "0"
	}
	stream, err := parseBoolean(streamVal, "udp_over_stream")
	if err != nil {
		return Config{}, err
	}
	modeOpt, err := q.option([]string{"udp_relay_mode", "udp-relay-mode", "udpRelayMode"}, nil)
	if err != nil {
		return Config{}, err
	}
	if err := q.requireOption([]string{"tfo"}, []string{"", "0", "false"}, strPtr("")); err != nil {
		return Config{}, err
	}
	if err := q.checkNoUnused("分享链接包含当前不支持的连接参数，请去掉多余参数或检查协议类型"); err != nil {
		return Config{}, err
	}
	result := map[string]any{
		"type":               "tuic",
		"server":             server,
		"port":               port,
		"uuid":               userUUID,
		"sni":                *sniOpt,
		"password":           tuicPass,
		"congestion_control": cc,
		"insecure":           insecureVal,
		"alpn":               strings.Split(alpnVal, ","),
		"udp_over_stream":    stream,
	}
	if modeOpt != nil && *modeOpt != "" {
		result["udp_relay_mode"] = strings.ToLower(*modeOpt)
	}
	return normalizeMap(result)
}
