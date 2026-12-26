#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
🔐 내 비밀번호 저장소  (로컬 전용 · 설치 없음 · v1.0)
====================================================
Python 3 표준 라이브러리만 씁니다. (pip install 필요 없음)

- 실행하면 http://127.0.0.1:8792 에서 열리고 기본 브라우저가 자동으로 뜹니다. (충돌 시 8793~ 자동 탐색)
- 암호화/복호화는 전부 브라우저 Web Crypto(PBKDF2-SHA256 250,000회 + AES-GCM-256)에서만 해요.
  서버는 평문·마스터 비밀번호를 절대 받지 않고, 암호문 blob 만 data/vault.enc.json 에 저장해요.
- 브라우저 캐시(localStorage)를 지워도 data/vault.enc.json 이 남아 있어요.
- GitHub(parksihoo201012345-lang/password-vault) main 브랜치의 version.json 으로 새 버전을 확인하고,
  화면의 '새 버전 있어요 · 업데이트하기' 배너 / '🔄 업데이트' 버튼으로 한 번에 적용해요.
  업데이트는 허용된 프로그램 파일만 교체하며 data/ 는 절대 건드리지 않고, server.py 문법이 깨졌으면 거부해요.
"""

import base64
import binascii
import json
import os
import re
import shutil
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8792"))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
VAULT_PATH = os.path.join(DATA_DIR, "vault.enc.json")
VAULT_PREV_PATH = os.path.join(DATA_DIR, "vault.enc.prev.json")
ERRORS_PATH = os.path.join(DATA_DIR, "errors.log")
VERSION_PATH = os.path.join(BASE_DIR, "version.json")

REPO = "parksihoo201012345-lang/password-vault"
REPO_BRANCH = "main"
# 테스트에서는 VAULT_REPO_RAW_BASE 로 로컬 모의 저장소를 가리킬 수 있어요.
REPO_RAW_BASE = (
    os.environ.get("VAULT_REPO_RAW_BASE")
    or ("https://raw.githubusercontent.com/%s/%s" % (REPO, REPO_BRANCH))
).rstrip("/")
UA = "password-vault/1.0 (local)"
KST = timezone(timedelta(hours=9))

MAX_VAULT_BYTES = 1024 * 1024          # 암호문 저장소 최대 1MB
MAX_UPDATE_FILE_BYTES = 2 * 1024 * 1024

VAULT_APP = "my-password-vault"
VAULT_VERSION = 1
KDF_NAME = "PBKDF2-SHA256"
CIPHER_NAME = "AES-GCM-256"
VAULT_KEYS = {"app", "version", "kdf", "iterations", "salt", "cipher", "iv", "ciphertext", "savedAt", "exportedAt"}

# 업데이트로 교체할 수 있는 프로그램 파일만 (data/ · *.vault.json 은 절대 포함하지 않음)
UPDATE_FILES = [
    "index.html", "styles.css", "app.js", "server.py", "version.json",
    "README.md", "Windows_실행.bat", "Mac_실행.command",
    "bg-denmark.jpg",
]
STATIC_FILES = {"index.html", "styles.css", "app.js", "version.json", "bg-denmark.jpg"}
MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".bat": "text/plain; charset=utf-8",
    ".command": "text/plain; charset=utf-8",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
}
# 업데이트로 받는 파일 중 이미지(바이너리) 확장자 — 매직 바이트로 진짜 이미지인지 검사해요
IMAGE_EXTS = (".jpg", ".jpeg", ".png", ".webp", ".svg")

try:
    sys.stdout.reconfigure(errors="replace")
    sys.stderr.reconfigure(errors="replace")
except Exception:  # noqa: BLE001
    pass

LOCK = threading.Lock()
LAST_CHECK = None   # 마지막 업데이트 확인 결과 (표시용)


# ============================================================ 작은 유틸

def now_kst():
    return datetime.now(KST)


def load_version():
    try:
        with open(VERSION_PATH, "r", encoding="utf-8") as f:
            meta = json.load(f)
        if not isinstance(meta, dict):
            return "1.0.0", {}
        return str(meta.get("version") or "1.0.0"), meta
    except Exception:  # noqa: BLE001
        return "1.0.0", {}


def add_error(where, message, detail=""):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(ERRORS_PATH, "a", encoding="utf-8") as f:
            f.write("[%s] %s — %s | %s\n" % (now_kst().strftime("%Y-%m-%d %H:%M:%S"), where, message, detail))
    except Exception:  # noqa: BLE001
        pass


# ============================================================ 암호문 저장소 검증

def _b64_bytes(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None


def validate_blob(blob):
    """저장소/백업 blob 은 암호문 + 키 유도 정보만 허용 (평문 항목·마스터 비밀번호 거부)."""
    if not isinstance(blob, dict):
        return "암호화된 저장소(JSON 객체)가 아니에요."
    extra = sorted(k for k in blob.keys() if k not in VAULT_KEYS)
    if extra:
        return "암호문 형식이 아니에요. 서버는 평문 항목을 받지 않아요 (허용되지 않은 항목: %s)." % ", ".join(str(x)[:30] for x in extra[:5])
    if blob.get("app") != VAULT_APP:
        return "비밀번호 저장소 암호문이 아니에요."
    if blob.get("version") != VAULT_VERSION:
        return "지원하지 않는 저장소 버전이에요."
    if blob.get("kdf") != KDF_NAME:
        return "암호화 방식(kdf) 정보가 올바르지 않아요."
    if blob.get("cipher") != CIPHER_NAME:
        return "암호화 방식(cipher) 정보가 올바르지 않아요."
    it = blob.get("iterations")
    if isinstance(it, bool) or not isinstance(it, int) or it < 10000 or it > 5000000:
        return "iterations 값이 올바르지 않아요."
    salt = _b64_bytes(blob.get("salt"))
    iv = _b64_bytes(blob.get("iv"))
    ct = _b64_bytes(blob.get("ciphertext"))
    if salt is None or len(salt) != 16:
        return "salt 값이 손상됐어요."
    if iv is None or len(iv) != 12:
        return "iv 값이 손상됐어요."
    if ct is None or len(ct) < 16:
        return "암호문이 손상됐어요."
    return None


def _atomic_write(path, data_bytes):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data_bytes)
    os.replace(tmp, path)


def save_vault_blob(blob):
    record = {k: blob[k] for k in ("app", "version", "kdf", "iterations", "salt", "cipher", "iv", "ciphertext")}
    record["savedAt"] = now_kst().isoformat(timespec="seconds")
    os.makedirs(DATA_DIR, exist_ok=True)
    # 직전 정상 파일은 한 부 남겨 둠 (깨진 파일로 덮어쓰는 사고 대비)
    if os.path.isfile(VAULT_PATH):
        try:
            shutil.copyfile(VAULT_PATH, VAULT_PREV_PATH)
        except Exception:  # noqa: BLE001
            pass
    text = json.dumps(record, ensure_ascii=False, indent=2)
    _atomic_write(VAULT_PATH, text.encode("utf-8"))
    try:
        os.chmod(VAULT_PATH, 0o600)
    except Exception:  # noqa: BLE001
        pass
    return record


def load_vault_record():
    """"(record, error_code)" — (None, "not_found") 이면 아직 저장소가 없음."""
    if not os.path.isfile(VAULT_PATH):
        return None, "not_found"
    try:
        with open(VAULT_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:  # noqa: BLE001
        return None, "corrupt"
    if not isinstance(data, dict):
        return None, "corrupt"
    return data, None


def delete_vault_files():
    removed = False
    for p in (VAULT_PATH, VAULT_PREV_PATH):
        try:
            if os.path.isfile(p):
                os.remove(p)
                removed = True
        except Exception:  # noqa: BLE001
            pass
    return removed


# ============================================================ 상태

def build_status():
    cur, meta = load_version()
    has_vault = os.path.isfile(VAULT_PATH)
    return {
        "ok": True,
        "app": "password-vault",
        "version": cur,
        "updated": meta.get("updated", ""),
        "notes": meta.get("notes", ""),
        "repo": REPO,
        "branch": REPO_BRANCH,
        "hasVault": has_vault,
        "vaultBytes": os.path.getsize(VAULT_PATH) if has_vault else 0,
        "dataFile": "data/vault.enc.json",
        "lastCheck": LAST_CHECK,
    }


# ============================================================ 업데이트

def _parse_ver(v):
    out = []
    for part in str(v or "0").split("."):
        m = re.match(r"\d+", part.strip())
        out.append(int(m.group(0)) if m else 0)
    while len(out) < 3:
        out.append(0)
    return tuple(out[:4])


def fetch_remote_version():
    req = urllib.request.Request(
        "%s/version.json?t=%d" % (REPO_RAW_BASE, int(time.time())),
        headers={"User-Agent": UA, "Cache-Control": "no-cache"},
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        meta = json.loads(resp.read().decode("utf-8"))
    if not isinstance(meta, dict):
        raise ValueError("version.json 형식 오류")
    return meta


def check_update():
    global LAST_CHECK
    cur, _ = load_version()
    try:
        meta = fetch_remote_version()
    except Exception as e:  # noqa: BLE001
        if isinstance(e, urllib.error.HTTPError):
            detail = "HTTP %s" % e.code
            if e.code == 404:
                msg = "업데이트 저장소(GitHub)에 아직 version.json이 없어요. 저장소가 만들어져 파일이 올라가면 자동으로 확인돼요."
            else:
                msg = "업데이트 서버(GitHub)에 연결하지 못했어요. 잠시 뒤 다시 눌러 주세요."
        else:
            detail = "%s: %s" % (type(e).__name__, e)
            msg = "업데이트 서버(GitHub)에 연결하지 못했어요. 인터넷 연결을 확인하거나 잠시 뒤 다시 눌러 주세요."
        LAST_CHECK = {"ok": False, "at": now_kst().isoformat(timespec="seconds"), "current": cur, "error": msg, "detail": detail}
        return {"ok": False, "current": cur, "remote": None, "updateAvailable": False, "error": msg, "detail": detail}
    remote = str(meta.get("version") or "").strip() or cur
    missing = missing_update_files(meta)
    newer = _parse_ver(remote) > _parse_ver(cur)
    res = {
        "ok": True,
        "current": cur,
        "remote": remote,
        # 새 버전이거나, 같은 버전인데 version.json 이 말하는 파일 중 빠진 것이 있으면 업데이트 가능
        "updateAvailable": bool(newer or missing),
        "repair": bool(missing and not newer),
        "missingFiles": missing,
        "notes": meta.get("notes", ""),
        "updated": meta.get("updated", ""),
    }
    LAST_CHECK = {"ok": True, "at": now_kst().isoformat(timespec="seconds"), "current": cur, "remote": remote,
                  "updateAvailable": res["updateAvailable"], "missingFiles": missing}
    return res


def _safe_update_name(name):
    if not isinstance(name, str) or name not in UPDATE_FILES:
        return False
    if "/" in name or "\\" in name or ".." in name:
        return False
    return True


def missing_update_files(meta):
    """version.json 의 files 중 _safe_update_name 을 통과하는데 이 폴더에 없는 파일 목록."""
    wanted = meta.get("files") if isinstance(meta, dict) and isinstance(meta.get("files"), list) else UPDATE_FILES
    out = []
    for fn in wanted:
        if not _safe_update_name(fn):
            continue
        if not os.path.isfile(os.path.join(BASE_DIR, fn)):
            out.append(fn)
    return out


def _looks_like_image(fn, data):
    low = fn.lower()
    if low.endswith((".jpg", ".jpeg")):
        return data[:3] == b"\xff\xd8\xff"
    if low.endswith(".png"):
        return data[:8] == b"\x89PNG\r\n\x1a\n"
    if low.endswith(".webp"):
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if low.endswith(".svg"):
        head = data[:1024].lstrip().lower()
        return head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head)
    return True


def apply_update(force=False):
    cur, _ = load_version()
    meta = fetch_remote_version()
    remote = str(meta.get("version") or "").strip() or cur
    missing = missing_update_files(meta)
    newer = _parse_ver(remote) > _parse_ver(cur)
    if not force and not newer and not missing:
        return {"ok": True, "updated": False, "version": cur, "remote": remote, "serverRestart": False, "files": []}
    wanted = meta.get("files") if isinstance(meta.get("files"), list) else UPDATE_FILES
    if not newer and missing:
        # 같은 버전인데 빠진 파일만 마저 받기 (예: 구버전 server.py 가 몰라서 건너뛴 배경 이미지)
        files = list(missing)
    else:
        files = [fn for fn in wanted if _safe_update_name(fn)]
        if "version.json" not in files:
            files.append("version.json")
    fetched = {}
    ts = int(time.time())
    for fn in files:
        req = urllib.request.Request(
            "%s/%s?t=%d" % (REPO_RAW_BASE, urllib.parse.quote(fn), ts),
            headers={"User-Agent": UA, "Cache-Control": "no-cache"},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = resp.read(MAX_UPDATE_FILE_BYTES + 1)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue  # 저장소에 없는 선택 파일은 건너뜀
            raise
        if not data or len(data) > MAX_UPDATE_FILE_BYTES:
            continue
        if fn.endswith(".py"):
            try:
                compile(data.decode("utf-8"), fn, "exec")
            except Exception as e:  # noqa: BLE001
                raise RuntimeError("%s 문법 검사 실패 — 업데이트를 취소했어요 (%s)" % (fn, e))
        if fn == "version.json":
            try:
                vm = json.loads(data.decode("utf-8"))
                if not isinstance(vm, dict) or not vm.get("version"):
                    raise ValueError("version 없음")
            except Exception as e:  # noqa: BLE001
                raise RuntimeError("version.json 형식 오류 — 업데이트를 취소했어요 (%s)" % e)
        if fn == "app.js":
            try:
                data.decode("utf-8")
            except Exception as e:  # noqa: BLE001
                raise RuntimeError("app.js 가 UTF-8 텍스트가 아니에요 — 업데이트를 취소했어요 (%s)" % e)
        if fn.lower().endswith(IMAGE_EXTS) and not _looks_like_image(fn, data):
            raise RuntimeError("%s 이(가) 올바른 이미지 파일이 아니에요 — 업데이트를 취소했어요." % fn)
        fetched[fn] = data
    if "server.py" not in fetched and "app.js" not in fetched and "index.html" not in fetched and not missing:
        raise RuntimeError("받을 파일이 없어요. GitHub 저장소에 파일이 올라갔는지 확인해 주세요.")
    if not fetched:
        raise RuntimeError("받을 파일이 없어요. GitHub 저장소에 파일이 올라갔는지 확인해 주세요.")
    # 검사가 끝난 뒤에만 교체 — data/ 와 *.vault.json 은 교체 목록에 없어서 절대 건드리지 않음
    data_before = os.path.isfile(VAULT_PATH)
    replaced = []
    for fn in files:
        if fn not in fetched:
            continue
        dst = os.path.join(BASE_DIR, fn)
        if os.path.abspath(dst).startswith(os.path.abspath(DATA_DIR) + os.sep):
            continue  # 이중 안전장치
        _atomic_write(dst, fetched[fn])
        if fn == "Mac_실행.command":
            try:
                os.chmod(dst, 0o755)
            except Exception:  # noqa: BLE001
                pass
        replaced.append(fn)
    data_after = os.path.isfile(VAULT_PATH)
    return {"ok": True, "updated": True, "version": remote, "remote": remote,
            "serverRestart": "server.py" in replaced, "files": replaced,
            "notes": meta.get("notes", ""), "dataPreserved": (data_before == data_after)}


def startup_update_check():
    try:
        res = check_update()
        if res.get("ok") and res.get("updateAvailable"):
            if res.get("repair"):
                # 버전은 같은데 빠진 파일만 있을 때(예: 구버전 server.py 가 몰라서 건너뛴 배경 이미지)
                # 방금 사용자가 누른 업데이트의 나머지이므로 시작하자마자 조용히 마저 받아요.
                try:
                    with LOCK:
                        done = apply_update(force=False)
                    if done.get("updated"):
                        print("[업데이트] v%s 파일 중 빠져 있던 %s 을(를) 자동으로 마저 받았어요."
                              % (done.get("version"), ", ".join(done.get("files") or res.get("missingFiles") or [])))
                        return
                except Exception as e:  # noqa: BLE001
                    print("[업데이트] 빠진 파일 마저 받기 실패: %s" % e)
            print("[업데이트] 새 버전 v%s 가 있어요 (지금 v%s) — 화면 상단 '새 버전 있어요 · 업데이트하기' 배너를 누르면 적용돼요."
                  % (res.get("remote"), res.get("current")))
        elif not res.get("ok"):
            print("[업데이트] 확인 못 함: %s" % (res.get("detail") or res.get("error") or ""))
    except Exception:  # noqa: BLE001
        pass


# ============================================================ HTTP 핸들러

class Handler(BaseHTTPRequestHandler):
    server_version = "password-vault/" + load_version()[0]

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _send(self, code, body=b"", ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, code=200):
        self._send(code, obj)

    def _err(self, message, status=400, detail="", **extra):
        payload = {"ok": False, "error": message}
        if detail:
            payload["detail"] = detail
        payload.update(extra)
        self._json(payload, status)

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        port = self.server.server_address[1]
        return host in ("127.0.0.1:%d" % port, "localhost:%d" % port, "127.0.0.1", "localhost")

    def _origin_ok(self):
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True  # 브라우저가 아닌 로컬 도구(curl 등)
        port = self.server.server_address[1]
        return origin in ("http://127.0.0.1:%d" % port, "http://localhost:%d" % port)

    def _drain_body(self, cap=16 * 1024 * 1024):
        """너무 큰 요청을 거절할 때, 응답이 끊기지 않도록 본문을 잠깐 비워 읽어요."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return
        remaining = min(n, cap)
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def _read_body(self, limit):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n < 0:
            raise ValueError("요청 길이가 올바르지 않아요.")
        if n > limit:
            raise OverflowError("요청이 너무 커요.")
        return self.rfile.read(n) if n else b""

    def _read_json(self, limit=MAX_VAULT_BYTES):
        raw = self._read_body(limit)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            raise ValueError("JSON 형식이 아니에요.")
        if not isinstance(data, dict):
            raise ValueError("JSON 객체가 아니에요.")
        return data

    # ---------------------------------------------------------- GET
    def do_GET(self):  # noqa: N802
        if not self._host_ok():
            return self._err("허용되지 않은 접근이에요.", 403)
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            return self._serve_static("index.html")
        if path.lstrip("/") in STATIC_FILES:
            return self._serve_static(path.lstrip("/"))
        if path == "/api/status":
            return self._json(build_status())
        if path == "/api/vault":
            data, code = load_vault_record()
            if code == "not_found":
                return self._send(204, b"", "application/json; charset=utf-8")  # 아직 저장소 없음 (본문 없음)
            if code == "corrupt":
                return self._err("저장된 데이터 파일이 손상됐어요.", 500, code="corrupt")
            return self._json(data)
        if path == "/api/update/check":
            return self._json(check_update())
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        return self._err("없는 주소예요.", 404)

    def _serve_static(self, name):
        fp = os.path.join(BASE_DIR, name)
        if not os.path.isfile(fp):
            return self._err("파일이 없어요: %s" % name, 404)
        ext = os.path.splitext(name)[1].lower()
        try:
            with open(fp, "rb") as f:
                data = f.read()
        except Exception as e:  # noqa: BLE001
            return self._err("파일을 읽지 못했어요 (%s)" % type(e).__name__, 500)
        return self._send(200, data, MIME.get(ext, "application/octet-stream"))

    # ---------------------------------------------------------- PUT
    def do_PUT(self):  # noqa: N802
        if not self._host_ok() or not self._origin_ok():
            return self._err("허용되지 않은 접근이에요.", 403)
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/vault":
            return self._err("없는 주소예요.", 404)
        try:
            blob = self._read_json(MAX_VAULT_BYTES)
        except OverflowError:
            self._drain_body()
            return self._err("저장소 파일이 너무 커요(1MB 이하).", 413)
        except ValueError as e:
            return self._err(str(e), 400)
        problem = validate_blob(blob)
        if problem:
            return self._err(problem, 400, code="invalid_blob")
        try:
            with LOCK:
                record = save_vault_blob(blob)
        except Exception as e:  # noqa: BLE001
            add_error("save", "저장소 파일을 쓰지 못했어요", repr(e))
            return self._err("저장소 파일을 쓰지 못했어요 (%s)." % type(e).__name__, 500)
        return self._json({"ok": True, "saved": "data/vault.enc.json", "savedAt": record.get("savedAt", "")})

    # ---------------------------------------------------------- DELETE
    def do_DELETE(self):  # noqa: N802
        if not self._host_ok() or not self._origin_ok():
            return self._err("허용되지 않은 접근이에요.", 403)
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/vault":
            return self._err("없는 주소예요.", 404)
        with LOCK:
            removed = delete_vault_files()
        return self._json({"ok": True, "removed": removed})

    # ---------------------------------------------------------- POST
    def do_POST(self):  # noqa: N802
        if not self._host_ok() or not self._origin_ok():
            return self._err("허용되지 않은 접근이에요.", 403)
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            payload = self._read_json(64 * 1024)
        except (ValueError, OverflowError) as e:
            return self._err(str(e), 400)

        if path == "/api/update/check":
            return self._json(check_update())

        if path == "/api/update/apply":
            try:
                with LOCK:
                    res = apply_update(force=bool(payload.get("force")))
                self._json(res)
                if res.get("serverRestart"):
                    threading.Timer(
                        0.8,
                        lambda: os.execv(sys.executable, [sys.executable, os.path.abspath(__file__), "--no-browser"]),
                    ).start()
                return
            except Exception as e:  # noqa: BLE001
                detail = "HTTP %s" % e.code if isinstance(e, urllib.error.HTTPError) else "%s: %s" % (type(e).__name__, e)
                add_error("업데이트", "업데이트에 실패했어요", detail)
                msg = str(e) if isinstance(e, RuntimeError) else "업데이트에 실패했어요. 인터넷 연결을 확인하거나 잠시 뒤 다시 눌러 주세요."
                if isinstance(e, urllib.error.HTTPError) and e.code == 404:
                    msg = "업데이트 저장소(GitHub)에 아직 파일이 없어요. 저장소가 만들어져 파일이 올라가면 자동으로 확인돼요."
                return self._err(msg, 502, detail)

        return self._err("없는 주소예요.", 404)


# ============================================================ 실행

def _port_in_use(p):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.15)
    try:
        s.connect(("127.0.0.1", p))
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except Exception:  # noqa: BLE001
            pass


def pick_port(start):
    for p in range(start, start + 12):
        if _port_in_use(p):
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if os.name != "nt":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            try:
                s.close()
            except Exception:  # noqa: BLE001
                pass
    return None


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    port = pick_port(PORT)
    if port is None:
        print("[안내] %d번부터 12개 포트가 모두 사용 중입니다. PORT 환경변수로 바꿔 주세요." % PORT)
        raise SystemExit(1)
    url = "http://127.0.0.1:%d/" % port
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        server.daemon_threads = True
    except OSError as e:
        print("[안내] 서버를 열지 못했습니다: %s" % e)
        raise SystemExit(1)

    cur, meta = load_version()
    print("=" * 60)
    print(" 🔐 내 비밀번호 저장소  v%s" % cur)
    print(" 주소: %s" % url)
    print(" 저장: data/vault.enc.json (암호문만 저장 — 평문·마스터 비밀번호는 서버로 오지 않아요)")
    print(" 업데이트: GitHub %s (%s)" % (REPO, REPO_BRANCH))
    print(" 끄는 방법: 이 창에서 Ctrl+C 또는 창 닫기")
    print("=" * 60)

    if "--no-browser" not in sys.argv:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    if os.environ.get("NO_UPDATE") != "1":
        threading.Thread(target=startup_update_check, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[안내] 서버를 끕니다.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
