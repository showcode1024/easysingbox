from .constants import *

class APIError(Exception):
    def __init__(self, status, message, code="", **detail):
        self.code, self.detail = code, detail
        self.status = status
        self.message = message
        super().__init__(message)


def now():
    return int(time.time())


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def integer(value, label, minimum=0, maximum=MAX_BYTES):
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise APIError(400, f"{label} 超出允许范围")
    return value


def text_value(value, label, minimum=1, maximum=128):
    if not isinstance(value, str):
        raise APIError(400, f"{label} 必须是文本")
    value = value.strip()
    if not minimum <= len(value) <= maximum or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise APIError(400, f"{label} 长度或字符不合法")
    return value


def error_text(value, label):
    if not isinstance(value, str) or len(value) > 3000:
        raise APIError(400, f"{label} 必须是长度不超过 3000 的文本")
    return " ".join(value.split())[:1500]


def boolean(value, label):
    if not isinstance(value, bool):
        raise APIError(400, f"{label} 必须是布尔值")
    return value


def valid_name(value):
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise APIError(400, "用户名仅允许 1–32 位英文字母或数字")
    return value


def valid_uuid(value):
    try:
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError()
        result = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise APIError(400, "UUID 格式不正确")
    return result


def valid_tuic(value):
    if not isinstance(value, str) or not PASS_RE.fullmatch(value):
        raise APIError(400, "TUIC 密码须为 6–128 位字母、数字、下划线或连字符")
    return value


def gen_ss2022_pass():
    return base64.b64encode(secrets.token_bytes(16)).decode("ascii")


def gen_snell_userkey():
    return secrets.token_hex(16)


def valid_ss2022_pass(value):
    if not isinstance(value, str) or not SS2022_PASS_RE.fullmatch(value):
        raise APIError(400, f"SS-2022 密钥须为 {SS2022_METHOD} 所需的 16 字节标准 Base64")
    return value


def valid_snell_userkey(value):
    if not isinstance(value, str) or not SNELL_USERKEY_RE.fullmatch(value):
        raise APIError(400, "Snell UserKey 须为 6–128 位字母、数字、下划线或连字符")
    return value


def valid_snell_psk(value):
    if not isinstance(value, str):
        raise APIError(400, "Snell PSK 必须是文本")
    raw = value.encode("utf-8")
    if not 12 <= len(raw) <= 255 or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise APIError(400, "Snell PSK 须为 12–255 字节且不能包含空白或控制字符")
    return value


def password_hash(password):
    salt = secrets.token_hex(16)
    encoded = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt}${encoded.hex()}"


def password_matches(password, stored):
    try:
        algo, rounds, salt, expected = stored.split("$")
        if algo != "pbkdf2_sha256" or not 1 <= int(rounds) <= 2_000_000:
            return False
        encoded = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(encoded.hex(), expected)
    except (ValueError, TypeError, AttributeError):
        return False


def validate_admin_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise APIError(400, "管理员密码须为 12–256 个字符")
    return password


def node_id_valid(value):
    if not isinstance(value, str) or not NODE_RE.fullmatch(value):
        raise APIError(400, "服务器 ID 不合法")
    return value


def user_id_valid(value):
    if not isinstance(value, str) or not USER_RE.fullmatch(value):
        raise APIError(400, "用户 ID 不合法")
    return value
