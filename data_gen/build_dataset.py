"""Synthetic dataset generator for local-pii-redactor.

Generates 30,000 training samples (data_gen/train.jsonl) and 1,000 validation
samples (data_gen/val.jsonl) covering four categories:
  1. cn_en_mixed        (30%): CN/EN daily chats & support tickets
  2. dev_logs_secrets   (25%): Developer stack traces, cloud keys, DB URIs, local paths
  3. structured_json_sql(20%): Valid nested JSON payloads & SQL statements
  4. hard_negatives     (25%): Versions, 127.0.0.1, order IDs, historical figures (0 tags)

Every sample undergoes strict automated validation (XML tag well-formedness,
character-exact verbatim restoration after tag stripping, and json.loads() checks
for JSON samples). Non-compliant samples are discarded and regenerated.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import re
import sys
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from faker import Faker

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

ALLOWED_TYPES = {
    "PERSON",
    "PHONE",
    "EMAIL",
    "WECHAT",
    "ID_CARD",
    "BANK_CARD",
    "ADDRESS",
    "IP_ADDRESS",
    "API_KEY",
    "PASSWORD",
    "DB_URI",
    "USERNAME",
}

TAG_OPEN_RE = re.compile(r'<PII type="([A-Z_]+)">')
TAG_STRIP_RE = re.compile(r'<PII type="[A-Z_]+">|</PII>')
TAG_FULL_RE = re.compile(r'<PII type="([A-Z_]+)">(.*?)</PII>', re.DOTALL)

ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
LOWER_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
HEX_CHARS = "0123456789abcdef"

CN_MOBILE_PREFIXES = (
    "130", "131", "132", "133", "134", "135", "136", "137", "138", "139",
    "150", "151", "152", "153", "155", "156", "157", "158", "159",
    "166", "171", "173", "175", "176", "177", "178",
    "180", "181", "182", "183", "184", "185", "186", "187", "188", "189",
    "191", "193", "195", "198", "199",
)

BANK_BINS = (
    ("622202", 19),  # ICBC
    ("622848", 19),  # ABC
    ("621700", 19),  # CCB
    ("622588", 16),  # CMB
    ("621483", 16),  # CMB
    ("622700", 19),  # BOC
    ("622609", 16),  # CEB
    ("439225", 16),  # Visa
    ("524091", 16),  # Mastercard
)

HISTORICAL_FIGURES = [
    "李白", "杜甫", "苏轼", "王安石", "欧阳修", "白居易", "陶渊明", "屈原",
    "司马迁", "诸葛亮", "曹操", "孙权", "孔子", "孟子", "庄子", "韩愈",
    "祖冲之", "张衡", "沈括", "李时珍", "鲁迅", "钱学森", "华罗庚",
    "Alan Turing", "Albert Einstein", "Isaac Newton", "Marie Curie",
    "Ada Lovelace", "Grace Hopper", "Linus Torvalds", "Nikola Tesla",
    "Charles Darwin", "Galileo Galilei", "Claude Shannon", "Donald Knuth",
    "John von Neumann", "Dennis Ritchie", "Ken Thompson", "Tim Berners-Lee",
]

CN_AREA_CODES = (
    "110101", "110105", "110108", "310104", "310115", "440106",
    "440305", "330106", "510107", "320102", "420106", "610113",
)
ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
ID_CHECK = ("1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2")

CN_CITIES_DISTRICTS = (
    ("北京市", "朝阳区", ("建国路", "光华路", "望京街", "酒仙桥路")),
    ("北京市", "海淀区", ("中关村大街", "知春路", "学院路", "上地十街")),
    ("上海市", "浦东新区", ("张江路", "科苑路", "世纪大道", "陆家嘴环路")),
    ("上海市", "徐汇区", ("漕溪北路", "淮海中路", "宜山路", "肇嘉浜路")),
    ("深圳市", "南山区", ("高新南一道", "科苑南路", "深南大道", "学府路")),
    ("杭州市", "西湖区", ("文三路", "天目山路", "余杭塘路", "教工路")),
    ("广州市", "天河区", ("天河路", "珠江西路", "黄埔大道西", "体育东路")),
    ("成都市", "高新区", ("天府大道中段", "益州大道", "剑南大道", "交子大道")),
)

BUILDINGS = (
    "SOHO现代城", "华星时代广场", "科技园大厦", "环球金融中心",
    "腾讯滨海大厦", "创智天地", "盈科中心", "金茂大厦",
)

EMAIL_DOMAINS = (
    "acme-tech.cn", "corp.io", "fintech.cn", "cloudmail.cn",
    "startup.ai", "example.com", "devmail.org", "enterprise.net",
)

MAX_INPUT_CHARS = 460
MAX_OUTPUT_CHARS = 800


def rand_str(rng: random.Random, chars: str, length: int) -> str:
    return "".join(rng.choices(chars, k=length))


def luhn_complete(prefix: str, total_len: int, rng: random.Random) -> str:
    body = prefix + rand_str(rng, "0123456789", total_len - len(prefix) - 1)
    digits = [int(c) for c in body]
    # Compute check digit for standard Luhn
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return body + str(check)


def sanitize_literal(val: str) -> str:
    """Ensure generated PII strings never introduce XML brackets or unescaped quotes/backslashes."""
    return (
        val.replace('"', "")
        .replace("'", "")
        .replace("\\", "")
        .replace("<", "")
        .replace(">", "")
        .replace("\n", " ")
        .replace("\r", " ")
        .strip()
    )


class EntityFactory:
    """Generates diverse realistic synthetic PII entities and safe distractors."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.faker_zh = Faker("zh_CN")
        self.faker_en = Faker("en_US")
        self.faker_zh.seed_instance(seed)
        self.faker_en.seed_instance(seed + 1)

    def person_zh(self) -> str:
        for _ in range(10):
            name = sanitize_literal(self.faker_zh.name())
            if name and name not in HISTORICAL_FIGURES:
                return name
        return "张明远"

    def person_en(self) -> str:
        for _ in range(10):
            name = sanitize_literal(self.faker_en.name())
            if name and name not in HISTORICAL_FIGURES:
                return name
        return "Alice Chen"

    def person_any(self) -> str:
        return self.person_zh() if self.rng.random() < 0.65 else self.person_en()

    def phone(self) -> str:
        prefix = self.rng.choice(CN_MOBILE_PREFIXES)
        num = prefix + rand_str(self.rng, "0123456789", 8)
        style = self.rng.random()
        if style < 0.65:
            return num
        if style < 0.80:
            return f"+86-{num}"
        if style < 0.90:
            return f"+86 {num}"
        if style < 0.95:
            return f"{num[:3]}-{num[3:7]}-{num[7:]}"
        # US phone format
        return f"+1-{self.rng.randint(200,989)}-{self.rng.randint(200,999)}-{self.rng.randint(1000,9999)}"

    def wechat(self) -> str:
        r = self.rng.random()
        if r < 0.35:
            return f"wxid_{rand_str(self.rng, LOWER_ALNUM, self.rng.randint(10, 14))}"
        if r < 0.70:
            handle = sanitize_literal(self.faker_en.user_name()).replace(".", "_")
            return f"{handle}_{self.rng.randint(10, 9999)}"
        return f"wx_{rand_str(self.rng, LOWER_ALNUM + '_', self.rng.randint(7, 11))}"

    def id_card(self) -> str:
        if self.rng.random() < 0.75:
            area = self.rng.choice(CN_AREA_CODES)
            year = self.rng.randint(1965, 2004)
            month = self.rng.randint(1, 12)
            day = self.rng.randint(1, 28)
            seq = f"{self.rng.randint(1, 999):03d}"
            body17 = f"{area}{year:04d}{month:02d}{day:02d}{seq}"
            s = sum(int(d) * w for d, w in zip(body17, ID_WEIGHTS))
            return body17 + ID_CHECK[s % 11]
        return sanitize_literal(self.faker_zh.ssn())

    def bank_card(self) -> str:
        bin_prefix, length = self.rng.choice(BANK_BINS)
        raw = luhn_complete(bin_prefix, length, self.rng)
        if self.rng.random() < 0.2:
            # Space-grouped 4-digit format
            return " ".join(raw[i : i + 4] for i in range(0, len(raw), 4))
        return raw

    def address_zh(self) -> str:
        if self.rng.random() < 0.55:
            city, district, streets = self.rng.choice(CN_CITIES_DISTRICTS)
            street = self.rng.choice(streets)
            num = self.rng.randint(1, 999)
            bldg = self.rng.choice(BUILDINGS)
            tower = self.rng.choice(["A座", "B座", "C座", "1栋", "3栋"])
            room = f"{self.rng.randint(1, 28)}{self.rng.randint(1, 12):02d}室"
            return f"{city}{district}{street}{num}号{bldg}{tower}{room}"
        return sanitize_literal(self.faker_zh.address())

    def address_any(self) -> str:
        if self.rng.random() < 0.8:
            return self.address_zh()
        return sanitize_literal(self.faker_en.address())

    def email(self) -> str:
        uname = sanitize_literal(self.faker_en.user_name()).lower()
        if not uname:
            uname = f"user{self.rng.randint(10, 999)}"
        domain = self.rng.choice(EMAIL_DOMAINS)
        return f"{uname}@{domain}"

    def public_ip(self) -> str:
        # Avoid 127.x, 0.x, 255.x
        while True:
            a = self.rng.choice([10, 47, 58, 101, 114, 118, 139, 172, 182, 192, 198, 203, 221])
            b = self.rng.randint(1, 254)
            c = self.rng.randint(1, 254)
            d = self.rng.randint(2, 253)
            if a == 172 and not (16 <= b <= 31):
                b = self.rng.randint(16, 31)
            if a == 192:
                b = 168
            return f"{a}.{b}.{c}.{d}"

    def aliyun_ak(self) -> str:
        return "LTAI5t" + rand_str(self.rng, ALNUM, 18)

    def aliyun_sk(self) -> str:
        return rand_str(self.rng, ALNUM, 30)

    def sk_key(self) -> str:
        prefix = self.rng.choice(["sk-proj-", "sk-live-", "sk-svcacct-", "sk-"])
        return prefix + rand_str(self.rng, ALNUM + "_-", self.rng.randint(32, 48))

    def github_pat(self) -> str:
        return "ghp_" + rand_str(self.rng, ALNUM, 36)

    def jwt(self) -> str:
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        sub = f'{{"sub":"usr_{self.rng.randint(100,99999)}","role":"admin"}}'.encode()
        pld = base64.urlsafe_b64encode(sub).decode().rstrip("=")
        sig = rand_str(self.rng, ALNUM + "-_", 43)
        return f"{hdr}.{pld}.{sig}"

    def password(self) -> str:
        special = self.rng.choice(["!", "@", "#", "$", "%", "_"])
        return (
            rand_str(self.rng, "ABCDEFGHJKLMNPQRSTUVWXYZ", 2)
            + rand_str(self.rng, "abcdefghijkmnpqrstuvwxyz", 4)
            + special
            + rand_str(self.rng, "23456789", 4)
            + rand_str(self.rng, ALNUM, 2)
        )

    def db_uri(self) -> str:
        scheme = self.rng.choice(["postgres", "postgresql", "redis", "mysql", "mongodb"])
        pwd = self.password()
        ip = self.public_ip()
        db_name = self.rng.choice(["orders_db", "prod_app", "ledger", "users", "billing", "0", "1"])
        if scheme == "redis":
            port = 6379
            user_part = "" if self.rng.random() < 0.7 else f"svc_cache"
            return f"redis://{user_part}:{pwd}@{ip}:{port}/{self.rng.choice(['0', '1', '2'])}"
        user = self.rng.choice(["admin_prod", "svc_user", "app_rw", "root", "db_owner"])
        port = {"postgres": 5432, "postgresql": 5432, "mysql": 3306, "mongodb": 27017}[scheme]
        return f"{scheme}://{user}:{pwd}@{ip}:{port}/{db_name}"

    def username(self) -> str:
        base = sanitize_literal(self.faker_en.first_name()).lower()
        suffix = self.rng.choice(["", "_dev", "_ops", f"{self.rng.randint(1, 99)}"])
        return f"{base}{suffix}"


def tag(entity_type: str, value: str) -> str:
    return f'<PII type="{entity_type}">{value}</PII>'


class PairBuilder:
    """Constructs perfectly aligned (input, output) strings from literal and tagged segments."""

    def __init__(self) -> None:
        self._in: list[str] = []
        self._out: list[str] = []

    def text(self, s: str) -> "PairBuilder":
        self._in.append(s)
        self._out.append(s)
        return self

    def pii(self, entity_type: str, val: str) -> "PairBuilder":
        self._in.append(val)
        self._out.append(tag(entity_type, val))
        return self

    def build(self) -> tuple[str, str]:
        return "".join(self._in), "".join(self._out)


# ============================================================================
# Category 1: CN/EN Mixed Daily Chats & Customer Support Tickets
# ============================================================================

def gen_cn_en_mixed(ef: EntityFactory) -> tuple[str, str, str]:
    r = ef.rng
    choice = r.randint(1, 7)
    b = PairBuilder()

    if choice == 1:
        b.text("Hi support team, 客户").pii("PERSON", ef.person_zh())
        b.text(" 刚才反馈登录异常，请回电 ").pii("PHONE", ef.phone())
        b.text(" 或联系微信 ").pii("WECHAT", ef.wechat())
        b.text("，账单回执发 ").pii("EMAIL", ef.email()).text("。")
        return *b.build(), "support_ticket_cn_en"

    if choice == 2:
        b.text("[HR Onboarding] 候选人 ").pii("PERSON", ef.person_any())
        b.text(" 身份证号 ").pii("ID_CARD", ef.id_card())
        b.text("，纸质 contract 寄往 ").pii("ADDRESS", ef.address_zh())
        b.text("，Tel: ").pii("PHONE", ef.phone()).text("。")
        return *b.build(), "hr_onboarding"

    if choice == 3:
        b.text("Hi Finance, 请把 ").pii("PERSON", ef.person_any())
        b.text(" 本月差旅报销打入银行卡 ").pii("BANK_CARD", ef.bank_card())
        b.text("，确认后请微信告知 ").pii("WECHAT", ef.wechat())
        b.text(" (backup email: ").pii("EMAIL", ef.email()).text(")。")
        return *b.build(), "finance_reimburse"

    if choice == 4:
        b.text("Delivery note: 收件人 ").pii("PERSON", ef.person_zh())
        b.text(" | Mobile: ").pii("PHONE", ef.phone())
        b.text(" | Address: ").pii("ADDRESS", ef.address_any())
        b.text("，请放前台勿电。")
        return *b.build(), "delivery_note"

    if choice == 5:
        b.text("客户实名申诉工单 #").text(str(r.randint(10000, 99999)))
        b.text("：applicant=").pii("PERSON", ef.person_zh())
        b.text("，ID=").pii("ID_CARD", ef.id_card())
        b.text("，绑卡 ").pii("BANK_CARD", ef.bank_card())
        b.text("，预留手机 ").pii("PHONE", ef.phone()).text("。")
        return *b.build(), "kyc_appeal"

    if choice == 6:
        b.text("Hey ").pii("PERSON", ef.person_en())
        b.text("，这是我同事 ").pii("PERSON", ef.person_zh())
        b.text(" 的联系方式：WeChat ").pii("WECHAT", ef.wechat())
        b.text("，Mail ").pii("EMAIL", ef.email())
        b.text("，他常驻 ").pii("ADDRESS", ef.address_zh()).text("。")
        return *b.build(), "colleague_intro"

    b.text("[Ops Chat] ").pii("PERSON", ef.person_any())
    b.text(" 刚从家里节点 ").pii("IP_ADDRESS", ef.public_ip())
    b.text(" 接入 VPN，如有紧急情况打 ").pii("PHONE", ef.phone())
    b.text(" 或加微信 ").pii("WECHAT", ef.wechat()).text("。")
    return *b.build(), "ops_chat"


# ============================================================================
# Category 2: Developer Stack Traces, Cloud Keys & Config Files
# ============================================================================

def gen_dev_logs_secrets(ef: EntityFactory) -> tuple[str, str, str]:
    r = ef.rng
    choice = r.randint(1, 7)
    b = PairBuilder()
    ts = f"2026-{r.randint(1,12):02d}-{r.randint(1,28):02d} {r.randint(0,23):02d}:{r.randint(0,59):02d}:{r.randint(0,59):02d}"

    if choice == 1:
        b.text(f"{ts} ERROR alibabacloud_oss2: SignatureDoesNotMatch ")
        b.text("AccessKeyId=").pii("API_KEY", ef.aliyun_ak())
        b.text(" AccessKeySecret=").pii("API_KEY", ef.aliyun_sk())
        b.text(f" region=cn-hangzhou status=403")
        return *b.build(), "aliyun_ak_sk_log"

    if choice == 2:
        uname = ef.username()
        b.text('Traceback (most recent call last):\n')
        b.text(f'  File "/Users/').pii("USERNAME", uname)
        b.text('/projects/agent/llm_client.py", line 84, in invoke\n')
        b.text('    api_key = "').pii("API_KEY", ef.sk_key()).text('"\n')
        b.text("openai.AuthenticationError: Incorrect API key for ").pii("EMAIL", ef.email())
        return *b.build(), "openai_traceback_macos"

    if choice == 3:
        b.text(f"[{ts}] FATAL db_pool: connection failed for ")
        b.pii("DB_URI", ef.db_uri())
        b.text(" (timeout=3000ms); fallback ")
        b.pii("DB_URI", ef.db_uri())
        b.text(" refused.")
        return *b.build(), "db_uri_failure_log"

    if choice == 4:
        uname = ef.username()
        b.text("DEBUG http_gateway: X-Forwarded-For: ").pii("IP_ADDRESS", ef.public_ip())
        b.text(" Authorization: Bearer ").pii("API_KEY", ef.jwt())
        b.text(f"\n  cache_dir=C:\\Users\\").pii("USERNAME", uname).text("\\AppData\\Local\\cache")
        return *b.build(), "jwt_and_windows_path"

    if choice == 5:
        b.text("# .env.production\n")
        b.text("POSTGRES_HOST=").pii("IP_ADDRESS", ef.public_ip()).text("\n")
        b.text("POSTGRES_PASSWORD=").pii("PASSWORD", ef.password()).text("\n")
        b.text("REDIS_PASSWORD=").pii("PASSWORD", ef.password()).text("\n")
        b.text("OPENAI_API_KEY=").pii("API_KEY", ef.sk_key())
        return *b.build(), "dotenv_passwords"

    if choice == 6:
        uname = ef.username()
        b.text(f"[CI] Runner /home/").pii("USERNAME", uname)
        b.text("/actions-runner failed: GITHUB_TOKEN=").pii("API_KEY", ef.github_pat())
        b.text(" ALIYUN_AK=").pii("API_KEY", ef.aliyun_ak())
        b.text(" owner=").pii("EMAIL", ef.email())
        return *b.build(), "ci_runner_secrets"

    b.text("database:\n")
    b.text("  url: \"").pii("DB_URI", ef.db_uri()).text("\"\n")
    b.text("  redis_password: \"").pii("PASSWORD", ef.password()).text("\"\n")
    b.text("  admin_email: \"").pii("EMAIL", ef.email()).text("\"")
    return *b.build(), "yaml_db_config"


# ============================================================================
# Category 3: Valid Nested JSON & SQL Statements
# ============================================================================

def build_json_pair(obj: Any, replacements: dict[str, tuple[str, str]], pretty: bool) -> tuple[str, str]:
    """Serialize obj containing unique placeholders, then replace into raw & tagged JSON strings."""
    raw = json.dumps(obj, ensure_ascii=False, indent=2 if pretty else None)
    inp = raw
    out = raw
    for token, (etype, val) in replacements.items():
        assert token in inp, f"Placeholder {token} missing after json.dumps"
        inp = inp.replace(token, val, 1)
        out = out.replace(token, tag(etype, val), 1)
    return inp, out


def gen_nested_json(ef: EntityFactory) -> tuple[str, str, str]:
    r = ef.rng
    pretty = r.random() < 0.3
    choice = r.randint(1, 4)

    if choice == 1:
        p1, ph1, em1 = ef.person_zh(), ef.phone(), ef.email()
        bc1, addr1 = ef.bank_card(), ef.address_zh()
        obj = {
            "event": "user.profile.updated",
            "version": f"1.{r.randint(0,9)}.{r.randint(0,9)}",
            "data": {
                "user": {"name": "__P1__", "phone": "__PH1__", "email": "__EM1__"},
                "billing": {"bank_card": "__BC1__", "address": "__AD1__"},
            },
        }
        reps = {
            "__P1__": ("PERSON", p1),
            "__PH1__": ("PHONE", ph1),
            "__EM1__": ("EMAIL", em1),
            "__BC1__": ("BANK_CARD", bc1),
            "__AD1__": ("ADDRESS", addr1),
        }
        inp, out = build_json_pair(obj, reps, pretty)
        return inp, out, "nested_json_user_billing"

    if choice == 2:
        ak, sk, oai, dsn = ef.aliyun_ak(), ef.aliyun_sk(), ef.sk_key(), ef.db_uri()
        obj = {
            "service": r.choice(["billing-worker", "auth-gateway", "order-sync"]),
            "credentials": {
                "aliyun": {"ak": "__AK__", "sk": "__SK__"},
                "openai": {"api_key": "__OAI__"},
            },
            "database": {"url": "__DSN__", "pool_size": r.choice([8, 16, 32])},
        }
        reps = {
            "__AK__": ("API_KEY", ak),
            "__SK__": ("API_KEY", sk),
            "__OAI__": ("API_KEY", oai),
            "__DSN__": ("DB_URI", dsn),
        }
        inp, out = build_json_pair(obj, reps, pretty)
        return inp, out, "nested_json_cloud_config"

    if choice == 3:
        ip1 = ef.public_ip()
        p1, ph1, wx1 = ef.person_zh(), ef.phone(), ef.wechat()
        p2, ph2 = ef.person_en(), ef.phone()
        obj = {
            "request": {"client_ip": "__IP1__", "status": 200},
            "payload": {
                "contacts": [
                    {"name": "__P1__", "phone": "__PH1__", "wechat": "__WX1__"},
                    {"name": "__P2__", "phone": "__PH2__"},
                ]
            },
        }
        reps = {
            "__IP1__": ("IP_ADDRESS", ip1),
            "__P1__": ("PERSON", p1),
            "__PH1__": ("PHONE", ph1),
            "__WX1__": ("WECHAT", wx1),
            "__P2__": ("PERSON", p2),
            "__PH2__": ("PHONE", ph2),
        }
        inp, out = build_json_pair(obj, reps, pretty)
        return inp, out, "nested_json_array_contacts"

    p1, id1, addr1 = ef.person_zh(), ef.id_card(), ef.address_zh()
    pwd1 = ef.password()
    obj = {
        "order_id": f"ORD-2026-{r.randint(1000, 9999)}",
        "amount": round(r.uniform(19.9, 999.0), 2),
        "customer": {"full_name": "__P1__", "id_card": "__ID1__", "address": "__AD1__"},
        "auth": {"temp_password": "__PW1__"},
    }
    reps = {
        "__P1__": ("PERSON", p1),
        "__ID1__": ("ID_CARD", id1),
        "__AD1__": ("ADDRESS", addr1),
        "__PW1__": ("PASSWORD", pwd1),
    }
    inp, out = build_json_pair(obj, reps, pretty)
    return inp, out, "nested_json_order_kyc"


def gen_sql_statement(ef: EntityFactory) -> tuple[str, str, str]:
    r = ef.rng
    choice = r.randint(1, 4)
    b = PairBuilder()

    if choice == 1:
        uid = r.randint(1000, 99999)
        b.text("INSERT INTO users (id, full_name, phone, email, id_card) VALUES (")
        b.text(f"{uid}, '").pii("PERSON", ef.person_zh())
        b.text("', '").pii("PHONE", ef.phone())
        b.text("', '").pii("EMAIL", ef.email())
        b.text("', '").pii("ID_CARD", ef.id_card()).text("');")
        return *b.build(), "sql_insert_user"

    if choice == 2:
        oid = r.randint(10000, 99999)
        b.text("UPDATE orders SET shipping_address = '").pii("ADDRESS", ef.address_zh())
        b.text("', contact_phone = '").pii("PHONE", ef.phone())
        b.text("', card_no = '").pii("BANK_CARD", ef.bank_card())
        b.text(f"' WHERE order_id = 'ORD-2026-{oid}';")
        return *b.build(), "sql_update_order"

    if choice == 3:
        b.text("SELECT id, wechat_id, last_login_ip FROM members WHERE real_name = '")
        b.pii("PERSON", ef.person_any())
        b.text("' AND wechat_id = '").pii("WECHAT", ef.wechat())
        b.text("' AND last_login_ip = '").pii("IP_ADDRESS", ef.public_ip()).text("';")
        return *b.build(), "sql_select_member"

    b.text("INSERT INTO api_credentials (service_name, api_key, db_uri, password_hash) VALUES ('")
    b.text(r.choice(["billing", "gateway", "analytics"])).text("', '")
    b.pii("API_KEY", ef.sk_key()).text("', '")
    b.pii("DB_URI", ef.db_uri()).text("', '")
    b.pii("PASSWORD", ef.password()).text("');")
    return *b.build(), "sql_insert_credentials"


def gen_structured_json_sql(ef: EntityFactory) -> tuple[str, str, str]:
    if ef.rng.random() < 0.55:
        return gen_nested_json(ef)
    return gen_sql_statement(ef)


# ============================================================================
# Category 4: Hard Negatives (25% of total, ZERO <PII> tags)
# ============================================================================

def gen_hard_negatives(ef: EntityFactory) -> tuple[str, str, str]:
    r = ef.rng
    choice = r.randint(1, 7)

    ver1 = f"v{r.randint(1, 4)}.{r.randint(0, 30)}.{r.randint(0, 20)}.{r.randint(0, 9)}"
    ver2 = f"{r.randint(3, 5)}.{r.randint(0, 14)}.{r.randint(0, 12)}"
    loopback = r.choice(["127.0.0.1", "0.0.0.0", "::1"])
    port = r.choice([3000, 5432, 6379, 8000, 8080, 9090])
    order_id = f"ORD-{r.randint(2024, 2026)}{r.randint(1,12):02d}{r.randint(1,28):02d}-{r.randint(10000, 99999)}"
    req_uuid = str(uuid.UUID(int=r.getrandbits(128), version=4))
    commit_hash = rand_str(r, HEX_CHARS, 12)
    fig1, fig2 = r.sample(HISTORICAL_FIGURES, 2)

    if choice == 1:
        text = (
            f"服务已升级至 {ver1}（Python {ver2}），本地监听 {loopback}:{port}，"
            f"关联变更单 {order_id}，commit={commit_hash}。"
        )
        return text, text, "hn_versions_loopback"

    if choice == 2:
        text = (
            f"技术专栏对比了 {fig1} 与 {fig2} 的代表性思想，并梳理了从 "
            f"1950 年至 2026 年计算机科学演进中的经典论文（参考编号 RFC {r.randint(1000, 9600)}）。"
        )
        return text, text, "hn_historical_figures"

    if choice == 3:
        text = (
            f"[2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}T14:22:10Z] WARN "
            f"request_id={req_uuid} order_id={order_id} status={r.choice([429, 502, 504])} "
            f"msg=\"dial tcp {loopback}:{port}: connection refused\""
        )
        return text, text, "hn_clean_dev_log"

    if choice == 4:
        obj = {
            "service": r.choice(["local-pii-redactor", "inference-gateway", "metrics-agent"]),
            "version": ver1,
            "server": {"host": loopback, "port": port, "workers": r.choice([2, 4, 8])},
            "trace": {"order_id": order_id, "request_id": req_uuid},
            "references": [fig1, fig2],
        }
        text = json.dumps(obj, ensure_ascii=False, indent=2 if r.random() < 0.3 else None)
        return text, text, "hn_clean_json"

    if choice == 5:
        text = (
            f"SELECT doc_id, title, version_tag FROM public_archives "
            f"WHERE author IN ('{fig1}', '{fig2}') AND version_tag = '{ver1}' "
            f"AND ref_order = '{order_id}';"
        )
        return text, text, "hn_clean_sql"

    if choice == 6:
        price = f"{r.randint(199, 9999)}.00"
        qps = r.choice([1000, 5000, 10000, 25000])
        text = (
            f"NVIDIA L4 24GB 显存单卡部署 {ver1}，支持 {qps}+ QPS 吞吐，"
            f"月度硬件成本约 ￥{price}，兼容 ISO 8601 与 HTTP/1.1 协议。"
        )
        return text, text, "hn_hardware_pricing"

    text = (
        f"Release notes {ver1}: 修复 {loopback}:{port} 在高并发压测下的内存抖动；"
        f"致敬 {fig1} 的经典算法设计（工单号 {order_id}）。"
    )
    return text, text, "hn_mixed_release_notes"


# ============================================================================
# Strict Automated Validation
# ============================================================================

def validate_sample(inp: str, out: str, category: str, is_json: bool) -> tuple[bool, str]:
    """Validate verbatim preservation, XML tag integrity, and JSON validity."""
    if not inp or not out:
        return False, "empty_text"
    if len(inp) > MAX_INPUT_CHARS or len(out) > MAX_OUTPUT_CHARS:
        return False, "length_exceeded"

    if category == "hard_negatives":
        if "<PII" in out or "</PII>" in out:
            return False, "tag_in_hard_negative"
        if out != inp:
            return False, "hard_negative_modified"
    else:
        # Must contain at least one valid PII tag
        matches = list(TAG_FULL_RE.finditer(out))
        if not matches:
            return False, "missing_pii_tags"
        # Ensure balanced tags with no stray/nested tags
        stripped_full = TAG_FULL_RE.sub("", out)
        if "<PII" in stripped_full or "</PII>" in stripped_full:
            return False, "malformed_or_nested_xml"
        for m in matches:
            etype, content = m.group(1), m.group(2)
            if etype not in ALLOWED_TYPES:
                return False, f"invalid_type_{etype}"
            if not content:
                return False, "empty_tag_content"

    # Strict character-for-character verbatim restoration check
    restored = TAG_STRIP_RE.sub("", out)
    if restored != inp:
        return False, "verbatim_mismatch"

    # Strict JSON validation (both tag-stripped and [REDACTED]-substituted)
    if is_json:
        try:
            json.loads(inp)
            json.loads(restored)
            redacted = TAG_FULL_RE.sub("[REDACTED]", out)
            json.loads(redacted)
        except json.JSONDecodeError:
            return False, "invalid_json"

    return True, "ok"


def generate_split(
    split_name: str,
    total_count: int,
    seed: int,
    seen_inputs: set[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ef = EntityFactory(seed=seed)

    # Exact counts: 30% cn_en_mixed, 25% dev_logs_secrets, 20% structured_json_sql, 25% hard_negatives
    hn_count = round(total_count * 0.25)
    cn_count = round(total_count * 0.30)
    dev_count = round(total_count * 0.25)
    struct_count = total_count - hn_count - cn_count - dev_count

    plan: list[tuple[str, Callable[[EntityFactory], tuple[str, str, str]], int]] = [
        ("cn_en_mixed", gen_cn_en_mixed, cn_count),
        ("dev_logs_secrets", gen_dev_logs_secrets, dev_count),
        ("structured_json_sql", gen_structured_json_sql, struct_count),
        ("hard_negatives", gen_hard_negatives, hn_count),
    ]

    records: list[dict[str, Any]] = []
    rejected_reasons: Counter[str] = Counter()
    subcategory_counts: Counter[str] = Counter()
    entity_type_counts: Counter[str] = Counter()

    for category, gen_fn, target in plan:
        accepted = 0
        attempts = 0
        max_attempts = target * 10 + 500
        while accepted < target:
            attempts += 1
            if attempts > max_attempts:
                raise RuntimeError(f"Exceeded max attempts generating {category} for {split_name}")

            inp, out, subcat = gen_fn(ef)
            is_json = subcat.startswith("nested_json") or subcat == "hn_clean_json"

            ok, reason = validate_sample(inp, out, category=category, is_json=is_json)
            if not ok:
                rejected_reasons[reason] += 1
                continue
            if inp in seen_inputs:
                rejected_reasons["duplicate_input"] += 1
                continue

            seen_inputs.add(inp)
            accepted += 1
            subcategory_counts[subcat] += 1
            for m in TAG_FULL_RE.finditer(out):
                entity_type_counts[m.group(1)] += 1

            records.append(
                {
                    "id": f"{split_name}_{len(records) + 1:05d}",
                    "category": category,
                    "subcategory": subcat,
                    "input": inp,
                    "output": out,
                }
            )

    ef.rng.shuffle(records)
    for idx, rec in enumerate(records, start=1):
        rec["id"] = f"{split_name}_{idx:05d}"

    stats = {
        "total": len(records),
        "categories": Counter(r["category"] for r in records),
        "subcategories": subcategory_counts,
        "entity_types": entity_type_counts,
        "rejected": rejected_reasons,
    }
    return records, stats


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def print_stats(name: str, stats: dict[str, Any]) -> None:
    total = stats["total"]
    print(f"\n=== {name} ({total:,} samples) ===")
    print("Category distribution:")
    for cat, cnt in stats["categories"].items():
        print(f"  - {cat:<22s}: {cnt:6d} ({100.0 * cnt / total:5.2f}%)")
    print("Subcategory distribution:")
    for sub, cnt in sorted(stats["subcategories"].items()):
        print(f"  - {sub:<26s}: {cnt:6d}")
    print("PII entity tag counts:")
    for etype, cnt in sorted(stats["entity_types"].items(), key=lambda kv: -kv[1]):
        print(f"  - {etype:<12s}: {cnt:6d}")
    if stats["rejected"]:
        print("Rejected & regenerated counts:")
        for reason, cnt in stats["rejected"].items():
            print(f"  - {reason:<22s}: {cnt:6d}")
    else:
        print("Rejected & regenerated counts: 0")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build synthetic PII redaction train/val datasets.")
    parser.add_argument("--train-size", type=int, default=30000, help="Number of training samples")
    parser.add_argument("--val-size", type=int, default=1000, help="Number of validation samples")
    parser.add_argument("--train-out", default="data_gen/train.jsonl", help="Output path for train.jsonl")
    parser.add_argument("--val-out", default="data_gen/val.jsonl", help="Output path for val.jsonl")
    parser.add_argument("--seed", type=int, default=20261212, help="Base random seed")
    args = parser.parse_args()

    t0 = time.perf_counter()
    seen_inputs: set[str] = set()

    train_records, train_stats = generate_split("train", args.train_size, args.seed, seen_inputs)
    val_records, val_stats = generate_split("val", args.val_size, args.seed + 99991, seen_inputs)

    train_path = Path(args.train_out)
    val_path = Path(args.val_out)
    write_jsonl(train_path, train_records)
    write_jsonl(val_path, val_records)

    elapsed = time.perf_counter() - t0
    print(f"Dataset generation completed in {elapsed:.2f}s")
    print(f"Saved train -> {train_path} ({train_path.stat().st_size / (1024 * 1024):.2f} MB)")
    print(f"Saved val   -> {val_path} ({val_path.stat().st_size / 1024:.1f} KB)")
    print_stats("TRAIN", train_stats)
    print_stats("VAL", val_stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
