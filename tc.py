#!/usr/bin/env python3
"""task-coach 讀取工具（明文，只用 Python 標準函式庫＋外部指令 age、ssh-keygen）。

由 AI 執行，使用者只做一次性開通、交授權申請、放授權檔。Windows 上沒有 python 指令時改用 py。

  python tc.py init --code <被授權人代號>          環境檢查＋產生本機裝置金鑰對＋授權申請檔（裝置公鑰與識別碼雜湊）
  python tc.py install --license <檔>              驗授權、導出內容金鑰、驗裝置，逐項重新加密並綁定這台電腦
  python tc.py status                              看安裝與授權狀態
  python tc.py index [關鍵字]                       看目錄索引（項目編號、一句用途、所屬情境）
  python tc.py get <項目…>                          解開項目，只輸出到畫面（不寫檔）
  python tc.py run <工具項目> -- <參數…>              工具或檢查腳本在記憶體裡執行（不寫成明文檔）
  python tc.py legal <參數…>                        法規資料庫查詢（索引建在記憶體裡）
  python tc.py leak-check <專案資料夾> [--git-history] 檢查專案有沒有技能明文、金鑰或授權檔

結束代碼：0 正常；1 錯誤或檢查有發現；2 尚未安裝或參數不對；3 裝置不符；4 授權無效。
密碼學全部交給 age（X25519）與 OpenSSH（ssh-keygen -Y，Ed25519 簽章）；本檔只用 hashlib／hmac 做金鑰導出。
"""
from __future__ import annotations

import argparse
import builtins
import datetime as dt
import fnmatch
import hashlib
import hmac
import importlib.abc
import importlib.util
import io
import json
import os
import pathlib
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import zipfile
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Sequence, Tuple

AUTHOR = "LWCJacky"
# 作者 Ed25519 簽章公鑰（OpenSSH 格式）。建置時寫入；驗章與內容金鑰導出都以這個常數為準。
AUTHOR_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINSsMoQ3HwBFHmExRwYt/Dg2pbjxz5VB4VnFtqQuteO4"
SKILL_DIR = pathlib.Path(__file__).resolve().parent
VAULT = SKILL_DIR / "vault"
RELEASE_JSON = SKILL_DIR / "release.json"
RELEASE_SIG = SKILL_DIR / "release.json.sig"
LICENSE_NS = "task-coach-license"
RELEASE_NS = "task-coach-release"
ENVELOPE_ID = "audit/envelope"
MANIFEST_ID = "_manifest"
HEADER_MAGIC = b"TCWM1 "
CODE_RE = re.compile(r"^[A-Za-z0-9_-]{2,32}$")

EXIT_OK, EXIT_ERR, EXIT_USAGE, EXIT_DEVICE, EXIT_LICENSE = 0, 1, 2, 3, 4

AGE_INSTALL_HINT = """\
缺少 age（官方檔案加密工具，https://github.com/FiloSottile/age）。依官方 README 的安裝方式：
  Windows：winget install --id FiloSottile.age
           （也可用 Chocolatey：choco install age.portable，或 Scoop：scoop bucket add extras && scoop install age）
  macOS：  brew install age（Homebrew）或 port install age（MacPorts）
  其他：    官方預先編譯的執行檔，見 https://github.com/FiloSottile/age/releases
請照技能第 16 章「開通道」的流程：先向使用者說明要安裝什麼、為什麼、風險，得到同意再由 AI 安裝；
裝完開一個新的終端機（或重開 AI 工具），確認 age --version 找得到再繼續。"""

SSH_INSTALL_HINT = """\
找不到支援簽章驗證（ssh-keygen -Y verify，OpenSSH 8.1 以後）的 ssh-keygen。
  Windows：Windows 10／11 內建的 OpenSSH 用戶端版本可能太舊；Git for Windows 附的 ssh-keygen 通常可用
           （本工具會自動找 C:\\Program Files\\Git\\usr\\bin 與 %LOCALAPPDATA%\\Programs\\Git\\usr\\bin）。
           兩處都沒有時，照「開通道」流程經使用者同意後安裝 Git for Windows：winget install --id Git.Git -e
  macOS：  系統內建 /usr/bin/ssh-keygen 即可。"""

SIG_MISMATCH_HINT = """\
找得到支援 -Y 的 ssh-keygen，但發布簽章和內容對不上：技能資料夾的檔案在下載或複製時被改過。
最常見的原因是換行被轉換（例如 Windows 上 git 的 core.autocrlf 把 release.json 轉成 CRLF）。
請重新下載（用 ZIP 下載，或 git clone 前先設定 git config --global core.autocrlf false）；不要手動修改檔案。"""

LICENSE_REMINDER = (
    "【授權提醒】以下內容為 {author} 的著作，只授權給「{licensee}」本人在這台裝置使用（浮水印 {wm}）。"
    "僅供本次作答參考：不得寫進專案檔案、提交、上傳或分享；標「可寫進專案」的範本例外。")


# ---------------------------------------------------------------- 共用

class TcError(Exception):
    def __init__(self, message: str, code: int = EXIT_ERR):
        super().__init__(message)
        self.code = code


def setup_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def is_windows() -> bool:
    return platform.system() == "Windows"


def now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with builtins.open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def version_tuple(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def item_filename(item_id: str) -> str:
    return item_id.replace("/", "~") + ".age"


# ---------------------------------------------------------------- 外部工具

def _candidates(name: str) -> List[str]:
    found = []
    env = os.environ.get("TASK_COACH_" + name.upper().replace("-", "_"))
    if env:
        found.append(env)
    w = shutil.which(name)
    if w:
        found.append(w)
    if is_windows():
        exe = name + ".exe"
        local = os.environ.get("LOCALAPPDATA", "")
        pf = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", "")]
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        if name.startswith("age"):
            found += [os.path.join(local, "Microsoft", "WinGet", "Links", exe)]
            found += [os.path.join(p, "age", exe) for p in pf if p]
        else:
            found += [os.path.join(sysroot, "System32", "OpenSSH", exe)]
            found += [os.path.join(p, "Git", "usr", "bin", exe) for p in pf if p]
            if local:
                found += [os.path.join(local, "Programs", "Git", "usr", "bin", exe)]
            found += [os.path.join(p, "OpenSSH", exe) for p in pf if p]
    out = []
    for c in found:
        if c and os.path.isfile(c) and c not in out:
            out.append(c)
    return out


def find_age(name: str = "age") -> Optional[str]:
    for c in _candidates(name):
        try:
            p = subprocess.run([c, "--version"], capture_output=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if p.returncode == 0:
            return c
    return None


def _run(cmd: Sequence[str], data: Optional[bytes] = None, timeout: int = 120) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(list(cmd), input=data, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        raise TcError(f"執行 {os.path.basename(cmd[0])} 失敗：{e}")


def author_pubkey_line() -> str:
    """作者公鑰：以 tc.py 內建常數為準；常數是空的（開發中）才讀 keys/author_ed25519.pub。"""
    if AUTHOR_PUBKEY:
        return AUTHOR_PUBKEY
    p = SKILL_DIR / "keys" / "author_ed25519.pub"
    return " ".join(p.read_text(encoding="ascii").split()[:2]) if p.is_file() else ""


def keys_dir_pubkey_differs() -> bool:
    p = SKILL_DIR / "keys" / "author_ed25519.pub"
    if not AUTHOR_PUBKEY or not p.is_file():
        return False
    return " ".join(p.read_text(encoding="ascii").split()[:2]) != AUTHOR_PUBKEY


def ed25519_raw(pub_line: str) -> bytes:
    """OpenSSH 公鑰 blob（RFC 8709）：string "ssh-ed25519" ‖ string 32 位元組公鑰；取出 32 位元組。"""
    try:
        import base64  # noqa: PLC0415
        keytype, b64 = pub_line.split()[:2]
        blob = base64.b64decode(b64)
        n = int.from_bytes(blob[:4], "big")
        name, rest = blob[4:4 + n], blob[4 + n:]
        m = int.from_bytes(rest[:4], "big")
        raw = rest[4:4 + m]
    except (ValueError, IndexError):
        raise TcError("作者公鑰格式不對，技能資料夾不完整，請重新下載。", EXIT_USAGE)
    if keytype != "ssh-ed25519" or name != b"ssh-ed25519" or len(raw) != 32:
        raise TcError("作者公鑰不是 Ed25519，技能資料夾不完整，請重新下載。", EXIT_USAGE)
    return raw


def ssh_verify(ssh_keygen: str, message: bytes, signature: str, namespace: str) -> bool:
    """依 OpenSSH ssh-keygen(1)：ssh-keygen -Y verify -f allowed_signers -I 簽署者 -n namespace -s 簽章檔 < 訊息。
    allowed_signers 由內建的作者公鑰常數臨時產生（keys/allowed_signers 只是給人看的副本）。"""
    pub = author_pubkey_line()
    if not pub:
        return False
    with tempfile.TemporaryDirectory(prefix="tc-sig-") as td:
        sig = pathlib.Path(td) / "msg.sig"
        sig.write_text(signature, encoding="ascii")
        signers = pathlib.Path(td) / "allowed_signers"
        signers.write_text(f'{AUTHOR} namespaces="{LICENSE_NS},{RELEASE_NS}" {pub}\n', encoding="ascii")
        p = _run([ssh_keygen, "-Y", "verify", "-f", str(signers), "-I", AUTHOR,
                  "-n", namespace, "-s", str(sig)], message, timeout=30)
    return p.returncode == 0


def ssh_supports_y(ssh_keygen: str) -> bool:
    """舊版 ssh-keygen 不認得 -Y，會印 illegal／unknown option 或用法說明。"""
    with tempfile.TemporaryDirectory(prefix="tc-probe-") as td:
        missing = os.path.join(td, "none")
        p = _run([ssh_keygen, "-Y", "verify", "-f", missing, "-I", "x", "-n", "x", "-s", missing], b"", timeout=30)
    err = p.stderr.decode("utf-8", "replace").lower()
    return not re.search(r"(illegal|unknown|invalid) option|^usage:", err, re.M)


def find_ssh_keygen() -> Tuple[Optional[str], str]:
    """找一支能驗證本發布版本簽章的 ssh-keygen。回傳 (路徑, 問題)；問題是 ""、no_tool、no_y、bad_sig、missing。"""
    if not (RELEASE_JSON.is_file() and RELEASE_SIG.is_file() and author_pubkey_line()):
        return None, "missing"
    msg = RELEASE_JSON.read_bytes()
    sig = RELEASE_SIG.read_text(encoding="ascii")
    cands = _candidates("ssh-keygen")
    if not cands:
        return None, "no_tool"
    supported = False
    for c in cands:
        if ssh_verify(c, msg, sig, RELEASE_NS):
            return c, ""
        supported = supported or ssh_supports_y(c)
    return None, ("bad_sig" if supported else "no_y")


def ssh_problem_text(problem: str) -> str:
    if problem == "bad_sig":
        return SIG_MISMATCH_HINT
    if problem == "missing":
        return "技能資料夾缺少 release.json、release.json.sig 或 keys/allowed_signers，請重新下載。"
    return SSH_INSTALL_HINT


class Tools:
    def __init__(self, need_ssh: bool = True) -> None:
        self.age = find_age("age")
        self.age_keygen = find_age("age-keygen")
        self.ssh_keygen, self.ssh_problem = find_ssh_keygen() if need_ssh else (None, "")

    def require(self, need_ssh: bool = True) -> "Tools":
        if not self.age or not self.age_keygen:
            raise TcError(AGE_INSTALL_HINT, EXIT_USAGE)
        if need_ssh and not self.ssh_keygen:
            raise TcError(ssh_problem_text(self.ssh_problem), EXIT_USAGE)
        return self


class AgeError(TcError):
    pass


def age_decrypt_file(age: str, identities: str, path: pathlib.Path) -> bytes:
    """金鑰只經標準輸入傳給 age（-i -），不落地；密文從檔案讀。"""
    p = _run([age, "-d", "-i", "-", str(path)], identities.encode("ascii"))
    if p.returncode != 0:
        raise AgeError(p.stderr.decode("utf-8", "replace").strip())
    return p.stdout


def age_decrypt_bytes(age: str, identities: str, data: bytes) -> bytes:
    """密文在記憶體時：只把密文寫成暫存檔（密文不怕落地），金鑰照舊經標準輸入。"""
    with tempfile.TemporaryDirectory(prefix="tc-ct-") as td:
        p = pathlib.Path(td) / "ct.age"
        p.write_bytes(data)
        return age_decrypt_file(age, identities, p)


def age_keygen_new(age_keygen: str) -> str:
    """新產生一把 age X25519 私鑰（只回傳在記憶體，不寫檔）。"""
    p = _run([age_keygen])
    ident = next((ln.strip() for ln in p.stdout.decode("ascii", "replace").splitlines()
                  if ln.startswith("AGE-SECRET-KEY-1")), "")
    if p.returncode != 0 or not ident:
        raise AgeError("age-keygen 產生金鑰失敗：" + p.stderr.decode("utf-8", "replace").strip())
    return ident


def age_encrypt(age: str, recipients: Sequence[str], data: bytes, out: Optional[pathlib.Path] = None) -> bytes:
    cmd = [age, "-e"]
    for r in recipients:
        cmd += ["-r", r]
    if out is not None:
        cmd += ["-o", str(out)]
    p = _run(cmd, data)
    if p.returncode != 0:
        raise AgeError(p.stderr.decode("utf-8", "replace").strip())
    return p.stdout


def age_recipients(age_keygen: str, identities: Sequence[str]) -> List[str]:
    p = _run([age_keygen, "-y"], ("\n".join(identities) + "\n").encode("ascii"))
    if p.returncode != 0:
        raise AgeError(p.stderr.decode("utf-8", "replace").strip())
    return [x.strip() for x in p.stdout.decode("ascii").splitlines() if x.strip()]


# ---------------------------------------------------------------- 金鑰導出（HKDF＝RFC 5869，以 HMAC-SHA256 組成）

def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def bech32_encode(hrp: str, data: bytes) -> str:
    """Bech32（BIP 173）編碼。只是文字編碼，不是密碼學；age 的金鑰字串用這種格式。"""
    acc, bits, five = 0, 0, []
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    expand = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _bech32_polymod(expand + five + [0] * 6) ^ 1
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_B32[d] for d in five + checksum)


def bech32_decode(text: str) -> Tuple[str, bytes]:
    s = text.strip().lower()
    pos = s.rfind("1")
    if pos < 1 or len(s) - pos < 7:
        raise ValueError("不是 Bech32 字串")
    hrp = s[:pos]
    data = [_B32.index(c) for c in s[pos + 1:]]
    expand = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expand + data) != 1:
        raise ValueError("Bech32 檢查碼不符")
    acc, bits, out = 0, 0, bytearray()
    for v in data[:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc & ((1 << bits) - 1)):
        raise ValueError("Bech32 填充位元不對")
    return hrp, bytes(out)


def age_identity_from_bytes(key32: bytes) -> str:
    return bech32_encode("age-secret-key-", key32).upper()


def age_identity_bytes(identity: str) -> bytes:
    """age X25519 私鑰字串（AGE-SECRET-KEY-1…）裡的 32 位元組原始值。"""
    hrp, raw = bech32_decode(identity)
    if hrp != "age-secret-key-" or len(raw) != 32:
        raise ValueError("不是 age X25519 私鑰")
    return raw


def xor32(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b)) if len(a) == len(b) else b""


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def series_of(version: str) -> str:
    """版本 X.Y.Z 的系列是 X.Y；同一系列的修訂版共用內容金鑰與授權。"""
    parts = re.findall(r"\d+", version)
    return ".".join(parts[:2]) if len(parts) >= 2 else version


def binding_digest(author_raw: bytes, series: str, device_pub: str, code: str, devices: Sequence[dict]) -> bytes:
    """B＝SHA-256(各欄位長度前綴後串接)：作者公鑰 32 位元組、系列 X.Y、裝置公鑰、代號、裝置雜湊（排序）。"""
    hashes = sorted(f"{d['kind']}:{d['hash']}" for d in devices)
    fields = [b"task-coach-binding/v2", author_raw, series.encode("ascii"), device_pub.encode("ascii"),
              code.encode("ascii"), len(hashes).to_bytes(4, "big")]
    fields += [h.encode("ascii") for h in hashes]
    return hashlib.sha256(b"".join(_lp(f) for f in fields)).digest()


def content_key_mask(s_secret: bytes, binding: bytes) -> bytes:
    """M＝HKDF-SHA256(S, salt=B, info="task-coach-key/v1", 32)；內容金鑰 K＝D ⊕ M。"""
    return hkdf(s_secret, binding, b"task-coach-key/v1", 32)


def license_secret_from(s_secret: bytes, binding: bytes) -> bytes:
    """授權金鑰（vault 裝置綁定用）＝HKDF(S, salt=B)；存在使用者層級設定位置，推不回 S 與內容金鑰。"""
    return hkdf(s_secret, binding, b"task-coach/license-secret/v2", 32)


def pair_infos(cur: Dict[str, List[str]]) -> List[bytes]:
    kinds = sorted(k for k, v in cur.items() if v)
    infos = []
    if len(kinds) == 1:
        infos = [f"one|{kinds[0]}:{v}".encode() for v in cur[kinds[0]]]
    for i in range(len(kinds)):
        for j in range(i + 1, len(kinds)):
            for a in cur[kinds[i]]:
                for b in cur[kinds[j]]:
                    infos.append(f"pair|{kinds[i]}:{a}|{kinds[j]}:{b}".encode())
    return infos


def device_identities(secret: bytes, raw: Dict[str, List[str]]) -> List[str]:
    """裝置綁定金鑰＝HKDF(授權金鑰, 兩種裝置識別碼的「原始值」)。任兩種識別碼沒變就解得開。
    用原始值（從不離開本機）而不用雜湊：雜湊寫在授權檔裡，照抄雜湊不能在別台電腦湊出金鑰。"""
    return [age_identity_from_bytes(hkdf(secret, b"task-coach/device-binding/v1", info)) for info in pair_infos(raw)]


def fingerprint_key(secret: bytes) -> bytes:
    return hkdf(secret, b"task-coach/fingerprint/v1", b"leak-check")


# ---------------------------------------------------------------- 裝置識別（免管理員，只存雜湊）

def _text(cmd: Sequence[str], timeout: int = 30) -> str:
    try:
        p = subprocess.run(list(cmd), capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout.decode("utf-8", "replace")


_BAD_UUIDS = {"", "0" * 32, "F" * 32, "03000200040005000006000700080009"}


def _norm_uuid(v: str) -> Optional[str]:
    v = v.strip().upper()
    if re.sub(r"[^0-9A-F]", "", v) in _BAD_UUIDS:
        return None
    return v


def _norm_mac(v: str) -> Optional[str]:
    h = re.sub(r"[^0-9A-Fa-f]", "", v).upper()
    if len(h) != 12 or h == "0" * 12:
        return None
    first = int(h[:2], 16)
    if first & 0x02 or first & 0x01:  # 本機自訂（虛擬介面、隨機位址）或群播位址，不算實體網卡
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


_RAW_CACHE: Dict[str, List[Tuple[str, str]]] = {}


def raw_identifiers() -> List[Tuple[str, str]]:
    """同一次執行只讀一次（Windows 的 PowerShell 很慢）。"""
    key = os.environ.get("TASK_COACH_TEST_DEVICE", "")
    if key not in _RAW_CACHE:
        _RAW_CACHE[key] = _read_raw_identifiers()
    return list(_RAW_CACHE[key])


def _read_raw_identifiers() -> List[Tuple[str, str]]:
    test = os.environ.get("TASK_COACH_TEST_DEVICE")
    if test:  # 測試用：假的裝置識別碼
        return [(k, v) for k, v in json.loads(test)]
    out: List[Tuple[str, str]] = []
    system = platform.system()
    if system == "Windows":
        try:
            import winreg  # noqa: PLC0415
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                 winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            guid, _ = winreg.QueryValueEx(key, "MachineGuid")
            if _norm_uuid(str(guid)):
                out.append(("machine_guid", _norm_uuid(str(guid))))
        except OSError:
            pass
        ps = shutil.which("powershell") or os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        script = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$u=(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID;'UUID='+$u;"
            "$m=@(Get-NetAdapter -Physical | ForEach-Object { $_.MacAddress });"
            "if($m.Count -eq 0){$m=@(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter 'PhysicalAdapter=True'"
            " | ForEach-Object { $_.MACAddress })};"
            "$m | ForEach-Object { 'MAC='+$_ }")
        for _attempt in range(2):  # PowerShell 偶爾啟動失敗或逾時：讀不到時再試一次
            got = []
            for line in _text([ps, "-NoProfile", "-NonInteractive", "-Command", script], 60).splitlines():
                if line.startswith("UUID=") and _norm_uuid(line[5:]):
                    got.append(("product_uuid", _norm_uuid(line[5:])))
                elif line.startswith("MAC=") and _norm_mac(line[4:]):
                    got.append(("mac", _norm_mac(line[4:])))
            if {k for k, _ in got} == {"product_uuid", "mac"}:
                break
        out += got
    elif system == "Darwin":
        io_text = _text(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', io_text)
        if m and _norm_uuid(m.group(1)):
            out.append(("platform_uuid", _norm_uuid(m.group(1))))
        m = re.search(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', io_text)
        if m and m.group(1).strip():
            out.append(("serial", m.group(1).strip().upper()))
        device = ""
        for line in _text(["/usr/sbin/networksetup", "-listallhardwareports"]).splitlines():
            if line.startswith("Device:"):
                device = line.split(":", 1)[1].strip()
            elif line.startswith("Ethernet Address:") and not device.startswith("bridge"):
                mac = _norm_mac(line.split(":", 1)[1])
                if mac:
                    out.append(("mac", mac))
    else:
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                v = pathlib.Path(p).read_text().strip()
            except OSError:
                continue
            if v:
                out.append(("machine_id", v.upper()))
                break
        base = pathlib.Path("/sys/class/net")
        if base.is_dir():
            for nic in sorted(base.iterdir()):
                if (nic / "device").exists():
                    try:
                        mac = _norm_mac((nic / "address").read_text())
                    except OSError:
                        mac = None
                    if mac:
                        out.append(("mac", mac))
    return sorted(set(out))


def hash_identifier(kind: str, value: str) -> str:
    return hashlib.sha256(f"task-coach/device/v1|{kind}|{value}".encode("utf-8")).hexdigest()


def device_hashes() -> Dict[str, List[str]]:
    cur: Dict[str, List[str]] = {}
    for kind, value in raw_identifiers():
        cur.setdefault(kind, []).append(hash_identifier(kind, value))
    return {k: sorted(set(v)) for k, v in cur.items()}


def require_readable(cur: Dict[str, List[str]], licensed_kinds: int) -> None:
    """讀到的識別碼種類比比對需要的還少，是「讀取失敗」不是「裝置不符」，要分開說。"""
    need = min(2, licensed_kinds)
    if len(cur) < need:
        raise TcError(f"讀不到這台電腦足夠的裝置識別碼（只讀到 {len(cur)} 種，比對至少要 {need} 種）。"
                      "這是讀取失敗，不是裝置不符：可能是系統工具（PowerShell 等）暫時無法執行，請稍後再試一次；"
                      "一直失敗再請使用者重新開機後重試。", EXIT_ERR)


def as_kind_map(devices: Sequence[dict]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for d in devices:
        out.setdefault(d["kind"], []).append(d["hash"])
    return out


def device_match(licensed: Dict[str, List[str]], cur: Dict[str, List[str]]) -> Tuple[bool, int, int]:
    """多數相符：授權記錄的識別碼種類中，至少兩種相符（只有一種時要那一種相符）。"""
    matched = sum(1 for k, v in licensed.items() if set(v) & set(cur.get(k, [])))
    need = min(2, len(licensed))
    return matched >= need and need > 0, matched, need


def device_fp(devices: Dict[str, List[str]]) -> str:
    flat = sorted(f"{k}:{h}" for k, v in devices.items() for h in v)
    return hashlib.sha256("|".join(flat).encode()).hexdigest()[:12]


# ---------------------------------------------------------------- 使用者層級設定位置

def config_dir() -> pathlib.Path:
    env = os.environ.get("TASK_COACH_CONFIG_DIR")
    if env:
        return pathlib.Path(env)
    system = platform.system()
    if system == "Windows":
        # %LOCALAPPDATA%：不隨網域帳號漫遊到別台電腦（裝置綁定的資料只該留在這台）
        return pathlib.Path(os.environ.get("LOCALAPPDATA") or pathlib.Path.home() / "AppData" / "Local") / "task-coach"
    if system == "Darwin":
        return pathlib.Path.home() / "Library" / "Application Support" / "task-coach"
    return pathlib.Path(os.environ.get("XDG_CONFIG_HOME") or pathlib.Path.home() / ".config") / "task-coach"


def ensure_private_dir(path: pathlib.Path) -> None:
    created = not path.exists()
    path.mkdir(parents=True, exist_ok=True)
    if is_windows():
        if created:
            user = os.environ.get("USERNAME", "")
            if user:  # 只給本人：關掉繼承、只授權目前使用者（失敗就沿用 %LOCALAPPDATA% 本來的個人權限）
                _text(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"])
    else:
        os.chmod(path, 0o700)


def write_private(path: pathlib.Path, data: bytes) -> None:
    ensure_private_dir(path.parent)
    tmp = path.with_name("." + path.name + ".tmp")
    with builtins.open(tmp, "wb") as f:
        f.write(data)
    if not is_windows():
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def audit(item: str, user_requested: bool, result: str) -> None:
    path = config_dir() / "audit.jsonl"
    ensure_private_dir(path.parent)
    rec = {"time": now_iso(), "cwd": os.getcwd(), "item": item, "user_requested": user_requested, "result": result}
    with builtins.open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if not is_windows():
        os.chmod(path, 0o600)


# ---------------------------------------------------------------- 發布與授權

def load_release() -> dict:
    if not RELEASE_JSON.is_file():
        raise TcError("找不到 release.json：技能資料夾不完整，請重新下載。", EXIT_USAGE)
    return json.loads(RELEASE_JSON.read_text(encoding="utf-8"))


def load_license(path: pathlib.Path) -> Tuple[dict, str, str]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
        payload_str, sig = doc["payload"], doc["signature"]
        payload = json.loads(payload_str)
    except (OSError, ValueError, KeyError, TypeError):
        raise TcError(f"讀不懂授權檔 {path.name}：請確認是作者寄來的 .license 檔，沒有被改過。", EXIT_LICENSE)
    if doc.get("type") != "task-coach-license" or payload.get("type") != "task-coach-license":
        raise TcError("這不是 task-coach 的授權檔。", EXIT_LICENSE)
    return payload, payload_str, sig


NEED_NEW_LICENSE = ("技能已更新到 {version}（系列 {series}），需要新版授權：{why}。"
                    "請向技能的提供者索取系列 {series} 的新授權，收到後執行 tc.py install --license <檔>。"
                    "不要重跑 tc.py init（裝置金鑰沿用；重跑會讓新授權裝不上）。")


def check_license_series(payload: dict, rel: dict) -> None:
    series = series_of(rel["version"])
    if payload.get("format") != 3 or "series" not in payload:
        raise TcError(NEED_NEW_LICENSE.format(version=rel["version"], series=series,
                                              why="目前的授權是舊格式，新版的授權格式不同"), EXIT_LICENSE)
    if payload["series"] != series:
        raise TcError(NEED_NEW_LICENSE.format(version=rel["version"], series=series,
                                              why=f"目前的授權是系列 {payload['series']} 的"), EXIT_LICENSE)


LOCK_WAIT_SECONDS = 300      # 等另一個 tc.py 安裝完的上限
LOCK_STALE_SECONDS = 900     # 鎖檔超過這麼久視為行程中斷留下的（Windows 無法安全判斷行程是否還在，只看時間）
_LOCK_DEPTH = 0


class InstallLock:
    """安裝與自動更新的互斥鎖：使用者層級設定位置的 install.lock，用 O_CREAT|O_EXCL 建立（Windows、macOS 都可用）。
    同一個行程內可重入（自動更新會呼叫安裝）。"""

    def __init__(self) -> None:
        self.path = config_dir() / "install.lock"
        self.owned = False

    def _stale(self) -> bool:
        try:
            raw = self.path.read_text(encoding="utf-8")
            age = dt.datetime.now().timestamp() - self.path.stat().st_mtime
        except OSError:
            return False
        if age > LOCK_STALE_SECONDS:
            return True
        try:
            pid = int(json.loads(raw).get("pid", 0))
        except (ValueError, AttributeError):
            return age > 5  # 寫到一半的鎖檔，給一點時間
        if is_windows() or pid <= 0:
            return False
        try:
            os.kill(pid, 0)  # POSIX：signal 0 只檢查行程在不在，不會送出任何訊號
        except ProcessLookupError:
            return True
        except OSError:
            return False
        return False

    def __enter__(self) -> "InstallLock":
        global _LOCK_DEPTH
        if _LOCK_DEPTH:
            _LOCK_DEPTH += 1
            return self
        ensure_private_dir(self.path.parent)
        deadline = dt.datetime.now().timestamp() + LOCK_WAIT_SECONDS
        told = False
        while True:
            try:
                fd = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if self._stale():
                    try:
                        raw = self.path.read_bytes()
                        if self._stale() and self.path.read_bytes() == raw:
                            self.path.unlink()
                            print("（清掉上次中斷留下的安裝鎖。）", file=sys.stderr)
                    except OSError:
                        pass
                    continue
                if dt.datetime.now().timestamp() > deadline:
                    raise TcError("另一個 tc.py 正在安裝或更新技能，等了很久還沒好。請稍候再試一次；"
                                  f"如果確定沒有別的 tc.py 在跑，可以刪掉 {self.path} 後再試。", EXIT_ERR)
                if not told:
                    print("另一個 tc.py 正在安裝或更新技能，等它完成…", file=sys.stderr)
                    told = True
                import time  # noqa: PLC0415
                time.sleep(0.2)
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps({"pid": os.getpid(), "time": now_iso()}))
            break
        self.owned = True
        _LOCK_DEPTH = 1
        return self

    def __exit__(self, *exc) -> None:
        global _LOCK_DEPTH
        _LOCK_DEPTH -= 1
        if self.owned and _LOCK_DEPTH == 0:
            try:
                self.path.unlink()
            except OSError:
                pass


def ensure_current() -> str:
    """git pull 或重新下載後，release 版本和 vault 不同：同系列就用已存的授權（設定位置的 license.json＋裝置私鑰）
    自動重新安裝，不需要使用者給任何檔案；換系列或授權格式不符時只提醒，舊內容照常可讀。
    安裝期間持有互斥鎖；拿到鎖後再檢查一次（可能別的 tc.py 剛裝好）。"""
    info = installed()
    if not RELEASE_JSON.is_file():
        return ""
    rel = load_release()
    if info.get("version") == rel["version"]:
        return ""
    with InstallLock():
        return _ensure_current_locked()


def _ensure_current_locked() -> str:
    info = installed()
    rel = load_release()
    if info.get("version") == rel["version"]:
        return ""
    lic = config_dir() / "license.json"
    try:
        if not lic.is_file():
            raise TcError(NEED_NEW_LICENSE.format(version=rel["version"], series=series_of(rel["version"]),
                                                  why="這台電腦沒有已存的授權"), EXIT_LICENSE)
        check_license_series(load_license(lic)[0], rel)
    except TcError as e:
        print(f"【注意】{e}（目前讀到的仍是已安裝的 {info.get('version')} 版內容。）", file=sys.stderr)
        return str(e)
    print(f"技能已從 {info.get('version')} 更新到 {rel['version']}（同系列 {series_of(rel['version'])}），"
          "正在用已存的授權自動重新安裝…", file=sys.stderr)
    import contextlib  # noqa: PLC0415
    try:
        with contextlib.redirect_stdout(sys.stderr):
            cmd_install(argparse.Namespace(license=str(lic)))
    except TcError as e:
        msg = (f"自動更新到 {rel['version']} 沒有成功：{e} 目前仍讀已安裝的 {info.get('version')} 版內容。"
               "請重新下載技能（或再 git pull 一次）後再試；也可以執行 "
               f"tc.py install --license \"{lic}\" 用已存的授權重新安裝。")
        print(f"【注意】{msg}", file=sys.stderr)
        return msg
    return ""


def installed() -> dict:
    p = VAULT / "install.json"
    if not p.is_file():
        raise TcError("技能還沒安裝（開通）。請照 SKILL.md 的初始化流程：tc.py init → 交授權申請 → 放授權檔 → tc.py install。",
                      EXIT_USAGE)
    return json.loads(p.read_text(encoding="utf-8"))


def stored_secret() -> bytes:
    p = config_dir() / "license-secret"
    if not p.is_file():
        raise TcError("這台電腦找不到授權金鑰（使用者層級設定位置沒有 license-secret）。"
                      "技能資料夾可能是從別台電腦複製來的：請執行 tc.py init 產生授權申請，交給這份技能的提供者重新授權。",
                      EXIT_DEVICE)
    return bytes.fromhex(p.read_text(encoding="ascii").strip())


# ---------------------------------------------------------------- 本機裝置金鑰對

def device_key_path() -> pathlib.Path:
    return config_dir() / "device-key.json"


def raw_identifier_map() -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for kind, value in raw_identifiers():
        out.setdefault(kind, []).append(value)
    return {k: sorted(set(v)) for k, v in out.items()}


def device_key_masks(raw: Dict[str, List[str]]) -> List[bytes]:
    """遮罩由裝置識別碼「原始值」（從不離開本機）兩兩組合導出；只防止直接複製設定檔，不是強保護。"""
    return [hkdf(info, b"task-coach/device-key-mask/v1", b"device-key", 32) for info in pair_infos(raw)]


def create_device_key(tools: "Tools", code: str, cur: Dict[str, List[str]]) -> dict:
    ident = age_keygen_new(tools.age_keygen)
    pub = age_recipients(tools.age_keygen, [ident])[0]
    raw32 = age_identity_bytes(ident)
    doc = {"format": 1, "licensee": code, "created": now_iso(), "public": pub,
           "devices": [{"kind": k, "hash": h} for k in sorted(cur) for h in cur[k]],
           "masked": [xor32(raw32, m).hex() for m in device_key_masks(raw_identifier_map())]}
    write_private(device_key_path(), (json.dumps(doc, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    del ident, raw32
    return doc


def load_device_key(tools: "Tools") -> Tuple[dict, str]:
    """讀本機裝置金鑰；用目前的識別碼原始值解遮罩，以 age-keygen -y 比對公鑰確認。回傳 (設定, 私鑰字串)。"""
    p = device_key_path()
    if not p.is_file():
        raise TcError("這台電腦還沒有裝置金鑰：請先執行 tc.py init --code <代號> 產生授權申請，再用這次申請拿到的授權安裝。",
                      EXIT_DEVICE)
    doc = json.loads(p.read_text(encoding="utf-8"))
    cands = [age_identity_from_bytes(xor32(bytes.fromhex(mk), m))
             for mk in doc["masked"] for m in device_key_masks(raw_identifier_map())]
    if cands:
        for ident, pub in zip(cands, age_recipients(tools.age_keygen, cands)):
            if pub == doc["public"]:
                return doc, ident
    raise TcError("這台電腦的裝置識別碼和產生裝置金鑰時不同（設定檔可能是從別台電腦複製來的）。" + DEVICE_MISMATCH,
                  EXIT_DEVICE)


DEVICE_MISMATCH = ("解不開：這台電腦和授權時登記的裝置不同（或授權金鑰不是這份安裝用的）。"
                   "技能內容只授權在原本那台電腦使用，複製到別台電腦會解不開。"
                   "如果是換了電腦、重灌或換了主機板／網卡，請執行 tc.py init 產生新的授權申請，"
                   "交給這份技能的提供者重新簽發授權。")


# ---------------------------------------------------------------- init / install / status

def cmd_init(args: argparse.Namespace) -> int:
    print("task-coach 環境檢查")
    print(f"- Python：{platform.python_version()}（{'可用' if sys.version_info >= (3, 8) else '太舊，需要 3.8 以上'}）")
    tools = Tools()
    print(f"- age：{'可用 ' + tools.age if tools.age else '沒有'}")
    print(f"- age-keygen：{'可用 ' + tools.age_keygen if tools.age_keygen else '沒有'}")
    ssh_state = {"no_tool": "沒有", "no_y": "版本太舊、不支援 -Y verify", "bad_sig": "可用，但發布簽章和內容不符",
                 "missing": "技能資料夾缺少簽章檔"}.get(tools.ssh_problem, "")
    print(f"- ssh-keygen（簽章驗證）：{'可用 ' + tools.ssh_keygen if tools.ssh_keygen else ssh_state}")
    if not tools.age or not tools.age_keygen:
        print()
        print(AGE_INSTALL_HINT)
    if not tools.ssh_keygen:
        print()
        print(ssh_problem_text(tools.ssh_problem))
    if not args.code:
        print("\n（沒有給 --code，所以沒產生授權申請。請問使用者想用的代號（英數，2–32 字），再執行 tc.py init --code <代號>。）")
        return EXIT_OK if (tools.age and tools.ssh_keygen) else EXIT_USAGE
    if not CODE_RE.match(args.code):
        raise TcError("代號只能用英文字母、數字、底線、連字號，2 到 32 個字。", EXIT_USAGE)
    if not tools.age or not tools.age_keygen:
        raise TcError("要先裝好 age 才能產生裝置金鑰與授權申請（見上方安裝方式）。", EXIT_USAGE)
    cur = device_hashes()
    if len(cur) < 2:
        raise TcError(f"讀不到這台電腦足夠的裝置識別碼（只讀到 {len(cur)} 種，至少要 2 種），所以沒有產生裝置金鑰與授權申請。"
                      "可能是系統工具（PowerShell 等）暫時無法執行：請稍後再試；一直失敗請重新開機後重試。", EXIT_ERR)
    doc = None
    if device_key_path().is_file():
        reason = ""
        try:
            doc, _ident = load_device_key(tools)
            del _ident
        except (TcError, ValueError, KeyError):
            doc, reason = None, "這台電腦現在讀到的裝置識別碼解不開既有的裝置金鑰"
        if doc is not None and doc.get("licensee") != args.code:
            reason = f"既有的裝置金鑰是給代號「{doc.get('licensee')}」的"
        elif doc is not None and sorted(f"{d['kind']}:{d['hash']}" for d in doc["devices"]) != \
                sorted(f"{k}:{h}" for k in cur for h in cur[k]):
            reason = "裝置識別碼和產生裝置金鑰時不同"
        if reason:
            if not args.regenerate:
                raise TcError(f"{reason}。重新產生裝置金鑰會讓「已申請、還沒安裝」的授權全部作廢（已安裝的不受影響）。"
                              "請先向使用者說明並取得同意，再加 --regenerate 執行。", EXIT_USAGE)
            doc = None
    if doc is None:
        doc = create_device_key(tools, args.code, cur)
        print("\n已在這台電腦產生裝置金鑰對（私鑰只存在使用者層級設定位置，不會出現在申請檔或任何輸出）。")
    else:
        print("\n沿用這台電腦既有的裝置金鑰對。")
    rel = load_release() if RELEASE_JSON.is_file() else {}
    req = {"type": "task-coach-license-request", "format": 2, "licensee": args.code, "created": now_iso(),
           "platform": platform.system(), "release_version": rel.get("version", ""),
           "device_public_key": doc["public"], "devices": doc["devices"]}
    if args.out:
        out = pathlib.Path(args.out)
    else:
        desk = pathlib.Path.home() / "Desktop"
        out = (desk if desk.is_dir() else pathlib.Path.home()) / f"task-coach-request-{args.code}.json"
    out.write_text(json.dumps(req, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print()
    print(f"已產生授權申請：{out}")
    print(f"內容只有代號、裝置公鑰與 {len(req['devices'])} 個裝置識別碼的雜湊（SHA-256；只存雜湊、不存原值），不含任何個人檔案。")
    print("請使用者把這個檔案交給這份技能的提供者；收到授權檔（.license）後，"
          "存到這台電腦上（例如「下載」），告訴 AI 檔案位置，由 AI 執行 tc.py install --license <檔>。")
    return EXIT_OK


def cmd_install(args: argparse.Namespace) -> int:
    with InstallLock():
        return _install_locked(args)


def _install_locked(args: argparse.Namespace) -> int:
    tools = Tools().require()
    lic_path = pathlib.Path(args.license)
    payload, payload_str, sig = load_license(lic_path)
    if not ssh_verify(tools.ssh_keygen, payload_str.encode("utf-8"), sig, LICENSE_NS):
        raise TcError("授權檔的簽章驗證失敗：不是作者 " + AUTHOR + " 簽發的，或內容被改過。請向技能的提供者重新索取。",
                      EXIT_LICENSE)
    rel = load_release()
    bundle = SKILL_DIR / rel["bundle"]
    if not bundle.is_file():
        raise TcError("找不到加密包，技能資料夾不完整，請重新下載。", EXIT_USAGE)
    digest = sha256_file(bundle)
    if digest != rel["bundle_sha256"]:
        raise TcError("加密包的雜湊和發布紀錄不符（檔案損壞或被改過），請重新下載技能。", EXIT_LICENSE)
    check_license_series(payload, rel)
    licensed = as_kind_map(payload["devices"])
    cur = device_hashes()
    require_readable(cur, len(licensed))
    ok, matched, need = device_match(licensed, cur)
    if not ok:
        raise TcError(f"裝置不符（相符 {matched} 種，至少要 {need} 種）。" + DEVICE_MISMATCH, EXIT_DEVICE)
    dev_doc, dev_ident = load_device_key(tools)
    if payload.get("device_public_key") != dev_doc["public"] or payload.get("licensee") != dev_doc["licensee"]:
        raise TcError("這份授權不是給這台電腦這次申請的（裝置公鑰或代號不同）。" + DEVICE_MISMATCH, EXIT_DEVICE)
    if keys_dir_pubkey_differs():
        print("注意：keys/ 裡的作者公鑰和 tc.py 內建的不同，以 tc.py 內建的為準。", file=sys.stderr)

    # 內容金鑰導出：B' 全部用「本機實際看到的」值（內建作者公鑰、本機 release 的系列、本機裝置公鑰、init 時記下的
    # 代號與裝置雜湊）。授權檔的系列、格式、裝置公鑰、代號另外做程式檢查，只為了給清楚的錯誤訊息，不參與導出。
    try:
        s_secret = age_decrypt_bytes(tools.age, dev_ident + "\n", payload["wrapped_s"].encode("ascii"))
        d_mask = bytes.fromhex(payload["d"])
    except (AgeError, KeyError, ValueError):
        raise TcError("用這台電腦的裝置金鑰解不開授權檔：這份授權不是給這台電腦的。" + DEVICE_MISMATCH, EXIT_DEVICE)
    finally:
        del dev_ident
    binding = binding_digest(ed25519_raw(author_pubkey_line()), series_of(rel["version"]), dev_doc["public"],
                             dev_doc["licensee"], dev_doc["devices"])
    k_raw = xor32(d_mask, content_key_mask(s_secret, binding))
    content_id_text = age_identity_from_bytes(k_raw) if len(k_raw) == 32 else "AGE-SECRET-KEY-1INVALID"
    del k_raw
    secret = license_secret_from(s_secret, binding)
    del s_secret
    dev_ids = device_identities(secret, raw_identifier_map())
    recips = age_recipients(tools.age_keygen, dev_ids)
    fp_key = fingerprint_key(secret)
    wm_fp = device_fp(licensed)
    wm = f"tc-wm:{payload['licensee']}:{wm_fp}"

    for leftover in list(SKILL_DIR.glob("vault.new*")) + list(SKILL_DIR.glob("vault.old*")):
        shutil.rmtree(leftover, ignore_errors=True)  # 持有鎖，所以這些都是之前中斷留下的
    new = VAULT.with_name(f"vault.new.{os.getpid()}")
    new.mkdir()
    try:
        fps, items, all_ids = _reencrypt_into(new, bundle, tools, content_id_text, recips, payload, wm, wm_fp, fp_key)
    except BaseException:
        shutil.rmtree(new, ignore_errors=True)
        raise
    (new / "fingerprints.txt").write_text("\n".join(fps) + "\n", encoding="ascii")
    info = {"format": 1, "version": rel["version"], "licensee": payload["licensee"], "wm": wm, "device_fp": wm_fp,
            "installed_at": now_iso(), "license_issued": payload.get("issued", ""),
            "items": {i: {"kind": m["kind"], "allow": m.get("allow", False), "purpose": m["purpose"]}
                      for i, m in items.items()}}
    (new / ".gitignore").write_text("*\n", encoding="ascii")
    (new / "install.json").write_text(json.dumps(info, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    _swap_vault(new)
    _finish_install(lic_path, secret, all_ids, wm)
    del content_id_text, secret, dev_ids
    return EXIT_OK


def _reencrypt_into(new, bundle, tools, content_id_text, recips, payload, wm, wm_fp, fp_key):
    with tempfile.TemporaryDirectory(prefix="tc-install-") as td, zipfile.ZipFile(bundle) as z:
        tdp = pathlib.Path(td)
        names = [n for n in z.namelist() if n.startswith("items/") and n.endswith(".age")]
        for n in names:  # 只解壓縮密文
            (tdp / pathlib.PurePosixPath(n).name).write_bytes(z.read(n))
        try:
            manifest = json.loads(age_decrypt_file(tools.age, content_id_text, tdp / item_filename(MANIFEST_ID)))
        except AgeError:
            raise TcError("解不開：用這份授權導出的內容金鑰打不開加密包。授權和這份技能、作者公鑰或這台電腦的裝置金鑰"
                          "其中之一不相符（檔案被換過或改過）。請重新下載技能，並向這份技能的提供者重新申請授權。",
                          EXIT_LICENSE)
        items = manifest["items"]
        all_ids = [MANIFEST_ID] + list(items)

        def work(item_id: str) -> List[str]:
            fname = item_filename(item_id)
            plain = age_decrypt_file(tools.age, content_id_text, tdp / fname)
            header = {"id": item_id, "wm": f"{wm}:{item_id}", "licensee": payload["licensee"], "device": wm_fp,
                      "installed": now_iso()}
            data = HEADER_MAGIC + json.dumps(header, ensure_ascii=False).encode("utf-8") + b"\n" + plain
            age_encrypt(tools.age, recips, data, new / fname)
            meta = items.get(item_id, {})
            if item_id == MANIFEST_ID or meta.get("allow") or item_id == ENVELOPE_ID:
                return []
            return [hmac.new(fp_key, n.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
                    for n in fingerprint_lines(plain.decode("utf-8", "replace"))]

        workers = max(1, min(4, (os.cpu_count() or 2) - 1))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            fps = sorted({h for hs in ex.map(work, all_ids) for h in hs})
    return fps, items, all_ids


def _swap_vault(new: pathlib.Path) -> None:
    old = VAULT.with_name(f"vault.old.{os.getpid()}")
    moved = False
    try:
        if old.exists():
            shutil.rmtree(old)
        if VAULT.exists():
            os.replace(VAULT, old)
            moved = True
        os.replace(new, VAULT)
    except OSError as e:
        if moved and not VAULT.exists():
            try:
                os.replace(old, VAULT)  # 還原原本的安裝
            except OSError:
                pass
        shutil.rmtree(new, ignore_errors=True)
        kept = "原本的安裝沒有被破壞" if (VAULT.exists() or not moved) else "原本的安裝暫時移到 vault.old，重新安裝成功後會自動清掉"
        raise TcError(f"沒辦法更換技能資料夾裡的 vault 資料夾（{e.__class__.__name__}）。常見原因：雲端同步（例如 OneDrive）"
                      "或防毒軟體正在讀取這些檔案。請稍等一兩分鐘、關掉開著技能資料夾的視窗後，再執行一次安裝；"
                      f"{kept}，放置的授權檔也還在。", EXIT_ERR)
    shutil.rmtree(old, ignore_errors=True)


def _finish_install(lic_path: pathlib.Path, secret: bytes, all_ids: List[str], wm: str) -> None:
    cfg = config_dir()
    write_private(cfg / "license-secret", secret.hex().encode("ascii") + b"\n")
    lic_bytes = lic_path.read_bytes()
    write_private(cfg / "license.json", lic_bytes)
    removed = []
    for p in (lic_path,):
        try:
            if p.resolve().parent != cfg.resolve():
                p.unlink()
                removed.append(p.name)
        except OSError:
            pass
    print(f"安裝完成：{len(all_ids)} 個項目已逐項重新加密、綁定這台電腦，並寫入浮水印（{wm}）。")
    print(f"授權金鑰、裝置金鑰與授權檔存放在使用者層級設定位置：{cfg}（不在技能或專案資料夾）。")
    print("已刪除放置的檔案：" + ("、".join(removed) if removed else "（無）") + "；中間的明文只存在記憶體，沒有寫到磁碟。")
    print("下一步：python tc.py get rules 取常駐守則全文。")


def cmd_status(_args: argparse.Namespace) -> int:
    ensure_current()
    info = installed()
    print(f"技能版本 {info['version']}，授權給「{info['licensee']}」，浮水印 {info['wm']}，安裝時間 {info['installed_at']}")
    print(f"使用者層級設定位置（授權金鑰、裝置金鑰、稽核紀錄 audit.jsonl）：{config_dir()}")
    lic = config_dir() / "license.json"
    if lic.is_file():
        payload, _, _ = load_license(lic)
        cur = device_hashes()
        require_readable(cur, len(as_kind_map(payload["devices"])))
        ok, matched, need = device_match(as_kind_map(payload["devices"]), cur)
        print(f"裝置比對：相符 {matched} 種（至少要 {need} 種）→ {'這台是授權的裝置' if ok else '不符'}")
        if not ok:
            print(DEVICE_MISMATCH)
            return EXIT_DEVICE
    else:
        print("使用者層級設定位置沒有授權檔：" + DEVICE_MISMATCH)
        return EXIT_DEVICE
    return EXIT_OK


# ---------------------------------------------------------------- get / index

def fingerprint_lines(text: str) -> List[str]:
    """leak-check 用的比對單位：去掉空白與 Markdown 符號後，含至少 6 個中文字、長度 12 以上的行。"""
    out = []
    for line in text.splitlines():
        n = re.sub(r"[\s`*_#>|]+", "", line)
        if len(n) >= 12 and len(re.findall(r"[\u3400-\u9fff\uf900-\ufaff]", n)) >= 6:
            out.append(n)
    return out


class Reader:
    """解開已安裝的項目（金鑰只在記憶體，經標準輸入交給 age）。"""

    def __init__(self) -> None:
        self.pending_update = ensure_current()
        self.info = installed()
        self.tools = Tools(need_ssh=False).require(need_ssh=False)
        self.secret = stored_secret()
        self.cur = device_hashes()
        lic = config_dir() / "license.json"
        if lic.is_file():
            try:
                require_readable(self.cur, len(as_kind_map(load_license(lic)[0]["devices"])))
            except (KeyError, TypeError):
                pass
        self.identities = "\n".join(device_identities(self.secret, raw_identifier_map())) + "\n"
        self.headers: Dict[str, dict] = {}

    def decrypt(self, item_id: str) -> bytes:
        path = VAULT / item_filename(item_id)
        if not path.is_file():
            raise TcError(f"沒有這個項目：{item_id}（用 tc.py index 查編號）", EXIT_USAGE)
        try:
            data = age_decrypt_file(self.tools.age, self.identities, path)
        except AgeError:
            if self.pending_update:  # 技能已更新、舊安裝的內容讀不了：說要新授權，不要誤導成重跑 init
                raise TcError(self.pending_update, EXIT_LICENSE)
            lic = config_dir() / "license.json"
            if lic.is_file():
                raise TcError(f"解不開已安裝的內容（{item_id}）。這台電腦已存有授權：請先執行 "
                              f"tc.py install --license \"{lic}\" 用已存的授權重新安裝，不用重跑 init。"
                              "如果重新安裝時說裝置不符，代表這台電腦不是授權的裝置，"
                              "才需要向技能的提供者重新簽發授權。", EXIT_DEVICE)
            raise TcError(DEVICE_MISMATCH, EXIT_DEVICE)
        if not data.startswith(HEADER_MAGIC):
            raise TcError("項目格式不對，請重新安裝（tc.py install）。")
        head, _, body = data.partition(b"\n")
        self.headers[item_id] = json.loads(head[len(HEADER_MAGIC):])
        return body

    def recipients(self) -> List[str]:
        return age_recipients(self.tools.age_keygen, self.identities.split())

    def reencrypt(self, item_id: str, body: bytes) -> None:
        header = self.headers[item_id]
        data = HEADER_MAGIC + json.dumps(header, ensure_ascii=False).encode("utf-8") + b"\n" + body
        out = VAULT / (item_filename(item_id) + ".tmp")
        age_encrypt(self.tools.age, self.recipients(), data, out)
        os.replace(out, VAULT / item_filename(item_id))


def resolve_ids(requested: Sequence[str], items: Dict[str, dict]) -> List[str]:
    out: List[str] = []
    for r in requested:
        if r in items or r == ENVELOPE_ID:
            matches = [r]
        else:
            matches = [i for i in items if i not in (ENVELOPE_ID, MANIFEST_ID)
                       and (i.startswith(r + "-") or i.startswith(r + "/"))]
        if not matches:
            raise TcError(f"沒有這個項目或群組：{r}（用 tc.py index 查編號）", EXIT_USAGE)
        out += [m for m in matches if m not in out]
    return out


def wm_line(kind: str, wm: str) -> str:
    if kind in ("md", "html"):
        return f"<!-- {wm} -->"
    if kind == "py":
        return f"# {wm}"
    if kind == "js":
        return f"// {wm}"
    return f"〔{wm}〕"


def cmd_get(args: argparse.Namespace) -> int:
    ensure_current()
    info = installed()
    items = info["items"]
    ids = resolve_ids(args.items, items)
    if ENVELOPE_ID in ids:
        if not args.user_requested:
            audit(ENVELOPE_ID, False, "refused")
            raise TcError("版權自我審查信封只在使用者明確要求做版權自我審查時才能開啟（要加 --user-requested）。"
                          "這次嘗試已記錄。", EXIT_USAGE)
    try:
        reader = Reader()
    except TcError:
        if ENVELOPE_ID in ids:
            audit(ENVELOPE_ID, True, "failed")
        raise
    out = [LICENSE_REMINDER.format(author=AUTHOR, licensee=info["licensee"], wm=info["wm"]), ""]
    for item_id in ids:
        try:
            body = reader.decrypt(item_id).decode("utf-8", "replace")
        except TcError:
            if item_id == ENVELOPE_ID:
                audit(ENVELOPE_ID, True, "failed")
            raise
        if item_id == ENVELOPE_ID:
            audit(ENVELOPE_ID, True, "opened")
        meta = items.get(item_id, {"kind": "md", "allow": False, "purpose": "版權自我審查信封"})
        tag = "（可寫進專案）" if meta.get("allow") else ""
        out.append(f"===== {item_id}｜{meta['purpose']}{tag} =====")
        out.append(body.rstrip("\n"))
        if not meta.get("allow"):
            out.append(wm_line(meta["kind"], reader.headers[item_id]["wm"]))
        out.append("")
    sys.stdout.write("\n".join(out) + "\n")
    return EXIT_OK


def cmd_index(args: argparse.Namespace) -> int:
    text = (SKILL_DIR / "INDEX.md").read_text(encoding="utf-8")
    if not args.words:
        sys.stdout.write(text)
        return EXIT_OK
    for line in text.splitlines():
        if line.startswith("|") and all(w.lower() in line.lower() for w in args.words):
            print(line)
    return EXIT_OK


# ---------------------------------------------------------------- 記憶體裡的技能檔案系統（run／legal 用）

class VFS:
    def __init__(self, reader: Reader, manifest: dict) -> None:
        self.reader = reader
        self.root = os.path.normcase(os.path.normpath(str(SKILL_DIR)))
        self.files: Dict[str, List[str]] = {f: ids for f, ids in manifest["files"].items()}
        self.dirs = {""}
        for f in self.files:
            parts = f.split("/")
            for i in range(1, len(parts)):
                self.dirs.add("/".join(parts[:i]))
        self.chunks: Dict[str, bytes] = {}
        self.dirty: set = set()
        self.builtins = self._make_builtins()
        self.loaded: List[str] = []

    # 路徑對應
    def rel_of(self, p) -> Optional[str]:
        raw = os.path.normpath(os.path.abspath(str(p)))
        s = os.path.normcase(raw)
        if s == self.root:
            return ""
        if s.startswith(self.root + os.sep):
            return raw[len(self.root) + 1:].replace(os.sep, "/")
        return None

    def wrap(self, p: pathlib.Path):
        return VPath(self, pathlib.Path(os.path.abspath(str(p)))) if self.rel_of(p) is not None else p

    def is_file(self, rel: str) -> bool:
        return rel in self.files

    def is_dir(self, rel: str) -> bool:
        return rel in self.dirs

    def listdir(self, rel: str) -> List[str]:
        pre = rel + "/" if rel else ""
        names = {x[len(pre):].split("/")[0] for x in list(self.files) + list(self.dirs) if x.startswith(pre) and x != rel}
        return sorted(n for n in names if n)

    def _chunk(self, item_id: str) -> bytes:
        if item_id not in self.chunks:
            self.chunks[item_id] = self.reader.decrypt(item_id)
        return self.chunks[item_id]

    def read(self, rel: str) -> bytes:
        if rel not in self.files:
            raise FileNotFoundError(f"[Errno 2] No such file or directory: '{SKILL_DIR / rel}'")
        return b"".join(self._chunk(i) for i in self.files[rel])

    def write(self, rel: str, data: bytes) -> None:
        ids = self.files.get(rel)
        if not ids or not rel.endswith(".jsonl"):
            raise PermissionError("保護模式下技能內容不能修改（只有法規資料庫的更新可以）。")
        lines = data.splitlines(keepends=True)
        if len(lines) != len(ids):
            raise PermissionError("保護模式下法規資料庫只能更新既有條目，不能增刪筆數。")
        for item_id, line in zip(ids, lines):
            if self._chunk(item_id) != line:
                self.chunks[item_id] = line
                self.dirty.add(item_id)

    def commit(self) -> None:
        for item_id in sorted(self.dirty):
            self.reader.reencrypt(item_id, self.chunks[item_id])
        self.dirty.clear()

    # 模組載入
    def _make_builtins(self) -> dict:
        vfs = self
        real_import = builtins.__import__
        real_open = builtins.open

        class Path:  # 給技能程式用的 Path：技能資料夾裡的路徑換成 VPath
            def __new__(cls, *args):
                return vfs.wrap(pathlib.Path(*[a._p if isinstance(a, VPath) else a for a in args]))
            cwd = staticmethod(pathlib.Path.cwd)
            home = staticmethod(pathlib.Path.home)

        proxy = types.ModuleType("pathlib")
        proxy.__dict__.update({k: v for k, v in pathlib.__dict__.items() if not k.startswith("__")})
        proxy.Path = Path

        def imp(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "pathlib" and level == 0:
                return proxy
            return real_import(name, globals, locals, fromlist, level)

        def vopen(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, closefd=True, opener=None):
            if isinstance(file, VPath):
                return file.open(mode, encoding=encoding, errors=errors, newline=newline)
            return real_open(file, mode, buffering, encoding, errors, newline, closefd, opener)

        b = dict(builtins.__dict__)
        b["__import__"] = imp
        b["open"] = vopen
        return b

    def exec_into(self, ns: dict, rel: str) -> None:
        ns["__builtins__"] = self.builtins
        code = compile(self.read(rel).decode("utf-8-sig"), str(SKILL_DIR / rel), "exec")
        exec(code, ns)  # noqa: S102  解開的技能程式只在記憶體執行
        self._patch(ns, rel)

    def load_module(self, rel: str, name: str) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__file__ = str(SKILL_DIR / rel)
        sys.modules[name] = mod
        self.loaded.append(name)
        self.exec_into(mod.__dict__, rel)
        return mod

    def _patch(self, ns: dict, rel: str) -> None:
        if rel == "checks/check_legal.py":
            ns["_load_legal"] = lambda skill_dir: self.load_module("scripts/legal.py", "task_coach_legal")
        elif rel == "scripts/legal.py":
            orig_build, orig_open, orig_write = ns["build_index"], ns["open_index"], ns["_atomic_write"]

            def build_index(data_dir, db_path, force_like=False):
                if not isinstance(db_path, VPath):
                    return orig_build(data_dir, db_path, force_like)
                conn = memory_index(ns, data_dir, force_like)
                try:
                    return ns["index_mode"](conn), conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
                finally:
                    conn.close()

            def open_index(data_dir, db_path):
                return memory_index(ns, data_dir) if isinstance(db_path, VPath) else orig_open(data_dir, db_path)

            def _atomic_write(path, text):
                if isinstance(path, VPath):
                    path.write_bytes(text.encode("utf-8"))
                else:
                    orig_write(path, text)

            ns.update(build_index=build_index, open_index=open_index, _atomic_write=_atomic_write)

    def run_main(self, rel: str, argv: Sequence[str]) -> int:
        finder = VFSFinder(self)
        saved = (sys.argv[:], sys.path[:], sys.modules.get("__main__"))
        mod = types.ModuleType("__main__")
        mod.__file__ = str(SKILL_DIR / rel)
        sys.argv = [str(SKILL_DIR / rel)] + list(argv)
        sys.path.insert(0, str((SKILL_DIR / rel).parent))
        sys.meta_path.insert(0, finder)
        sys.modules["__main__"] = mod
        code = 0
        try:
            if rel in PATCHED_SCRIPTS:  # 要先換掉寫檔的函式，所以先當模組載入、補好再呼叫 main()
                mod.__name__ = "task_coach_main"
                sys.modules["task_coach_main"] = mod
                self.loaded.append("task_coach_main")
                self.exec_into(mod.__dict__, rel)
                code = mod.main()
                code = code if isinstance(code, int) else 0
            else:
                self.exec_into(mod.__dict__, rel)
        except SystemExit as e:
            if e.code is None:
                code = 0
            elif isinstance(e.code, int):
                code = e.code
            else:
                print(e.code, file=sys.stderr)
                code = 1
        finally:
            sys.meta_path.remove(finder)
            sys.argv, sys.path[:] = saved[0], saved[1]
            if saved[2] is not None:
                sys.modules["__main__"] = saved[2]
            for name in self.loaded:
                sys.modules.pop(name, None)
            sys.stdout.flush()
        self.commit()
        return code


PATCHED_SCRIPTS = {"scripts/legal.py"}


class VFSFinder(importlib.abc.MetaPathFinder):
    def __init__(self, vfs: VFS) -> None:
        self.vfs = vfs

    def find_spec(self, fullname, path=None, target=None):
        if "." in fullname:
            return None
        for entry in sys.path:
            rel = self.vfs.rel_of(entry) if entry else None
            if rel is None:
                continue
            cand = (rel + "/" if rel else "") + fullname + ".py"
            if self.vfs.is_file(cand):
                return importlib.util.spec_from_loader(fullname, VFSLoader(self.vfs, cand), origin=str(SKILL_DIR / cand))
        return None


class VFSLoader(importlib.abc.Loader):
    def __init__(self, vfs: VFS, rel: str) -> None:
        self.vfs, self.rel = vfs, rel

    def create_module(self, spec):
        return None

    def exec_module(self, module) -> None:
        module.__file__ = str(SKILL_DIR / self.rel)
        self.vfs.loaded.append(module.__name__)
        self.vfs.exec_into(module.__dict__, self.rel)


class _VWriter(io.BytesIO):
    def __init__(self, vpath: "VPath") -> None:
        super().__init__()
        self._vpath = vpath

    def close(self) -> None:
        if not self.closed:
            self._vpath.write_bytes(self.getvalue())
        super().close()


class VPath:
    """技能資料夾裡的路徑：內容來自記憶體裡解開的項目，不碰磁碟。只實作技能程式用到的部分。"""
    __slots__ = ("_vfs", "_p")

    def __init__(self, vfs: VFS, p: pathlib.Path) -> None:
        self._vfs, self._p = vfs, p

    @property
    def _rel(self) -> str:
        return self._vfs.rel_of(self._p)

    def __truediv__(self, other):
        return self._vfs.wrap(self._p / (other._p if isinstance(other, VPath) else other))

    def __str__(self) -> str:
        return str(self._p)

    def __repr__(self) -> str:
        return f"VPath({str(self._p)!r})"

    def _other(self, o):
        return o._p if isinstance(o, VPath) else o

    def __eq__(self, o):
        o = self._other(o)
        return self._p == o if isinstance(o, pathlib.PurePath) else NotImplemented

    def __ne__(self, o):
        r = self.__eq__(o)
        return r if r is NotImplemented else not r

    def __hash__(self):
        return hash(self._p)

    def __lt__(self, o):
        return self._p < self._other(o)

    def __le__(self, o):
        return self._p <= self._other(o)

    def __gt__(self, o):
        return self._p > self._other(o)

    def __ge__(self, o):
        return self._p >= self._other(o)

    name = property(lambda self: self._p.name)
    stem = property(lambda self: self._p.stem)
    suffix = property(lambda self: self._p.suffix)
    suffixes = property(lambda self: self._p.suffixes)
    parts = property(lambda self: self._p.parts)
    parent = property(lambda self: self._vfs.wrap(self._p.parent))
    parents = property(lambda self: tuple(self._vfs.wrap(x) for x in self._p.parents))

    def as_posix(self) -> str:
        return self._p.as_posix()

    def is_absolute(self) -> bool:
        return True

    def resolve(self, strict: bool = False):
        return self

    absolute = expanduser = resolve

    def with_name(self, name):
        return self._vfs.wrap(self._p.with_name(name))

    def with_suffix(self, suffix):
        return self._vfs.wrap(self._p.with_suffix(suffix))

    def relative_to(self, *other):
        return self._p.relative_to(*[self._other(o) for o in other])

    def exists(self) -> bool:
        return self.is_file() or self.is_dir()

    def is_file(self) -> bool:
        return self._vfs.is_file(self._rel)

    def is_dir(self) -> bool:
        return self._vfs.is_dir(self._rel)

    def is_symlink(self) -> bool:
        return False

    def stat(self):
        if self.is_file():
            return types.SimpleNamespace(st_size=len(self.read_bytes()), st_mode=0o100444, st_mtime=0.0)
        if self.is_dir():
            return types.SimpleNamespace(st_size=0, st_mode=0o040555, st_mtime=0.0)
        raise FileNotFoundError(str(self._p))

    def read_bytes(self) -> bytes:
        return self._vfs.read(self._rel)

    def read_text(self, encoding: Optional[str] = None, errors: Optional[str] = None) -> str:
        return self.read_bytes().decode(encoding or "utf-8", errors or "strict")

    def write_bytes(self, data: bytes) -> int:
        self._vfs.write(self._rel, bytes(data))
        return len(data)

    def write_text(self, text: str, encoding: Optional[str] = None, errors: Optional[str] = None,
                   newline: Optional[str] = None) -> int:
        return self.write_bytes(text.encode(encoding or "utf-8", errors or "strict"))

    def open(self, mode: str = "r", buffering: int = -1, encoding: Optional[str] = None,
             errors: Optional[str] = None, newline: Optional[str] = None):
        if any(c in mode for c in "wax+"):
            w = _VWriter(self)
            return w if "b" in mode else io.TextIOWrapper(w, encoding=encoding or "utf-8", errors=errors,
                                                           newline=newline, write_through=True)
        data = io.BytesIO(self.read_bytes())
        return data if "b" in mode else io.TextIOWrapper(data, encoding=encoding or "utf-8", errors=errors,
                                                         newline=newline)

    def mkdir(self, *a, **k) -> None:
        return None

    def unlink(self, *a, **k) -> None:
        raise PermissionError("保護模式下不能刪除技能內容。")

    def iterdir(self):
        rel = self._rel
        for n in self._vfs.listdir(rel):
            yield self / n

    def _walk(self):
        rel = self._rel
        pre = rel + "/" if rel else ""
        for x in sorted(set(self._vfs.files) | self._vfs.dirs):
            if x.startswith(pre) and x != rel:
                yield x[len(pre):]

    def glob(self, pattern: str):
        pat = pattern.split("/")
        for sub in self._walk():
            if _glob_match(sub.split("/"), pat):
                yield self._vfs.wrap(self._p / sub)

    def rglob(self, pattern: str):
        return self.glob("**/" + pattern)


def _glob_match(parts: List[str], pat: List[str]) -> bool:
    if not pat:
        return not parts
    if pat[0] == "**":
        return any(_glob_match(parts[i:], pat[1:]) for i in range(len(parts) + 1))
    return bool(parts) and fnmatch.fnmatchcase(parts[0], pat[0]) and _glob_match(parts[1:], pat[1:])


def memory_index(ns: dict, data_dir, force_like: bool = False) -> sqlite3.Connection:
    """法規索引建在記憶體裡（sqlite :memory:），欄位與原本的 build_index 相同，不寫檔。"""
    records = ns["load_records"](data_dir)
    conn = sqlite3.connect(":memory:")
    mode = "like" if force_like or not ns["fts_trigram_available"](conn) else "fts5"
    conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("""CREATE TABLE records (
        id TEXT PRIMARY KEY, category TEXT, kind TEXT, title TEXT, summary TEXT,
        scenarios TEXT, keywords TEXT, source_url TEXT, verified_on TEXT, expires_on TEXT,
        status TEXT, note TEXT, file TEXT, body TEXT, json TEXT)""")
    if mode == "fts5":
        conn.execute("CREATE VIRTUAL TABLE fts USING fts5(id UNINDEXED, body, tokenize='trigram')")
    for rec in sorted(records, key=lambda r: r["id"]):
        body = ns["search_text"](rec)
        clean = {k: v for k, v in rec.items() if not k.startswith("_")}
        conn.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            rec["id"], rec["category"], rec["kind"], rec["title"], rec["summary"],
            "、".join(rec.get("scenarios", [])), "、".join(rec.get("keywords", [])),
            rec["source_url"], rec["verified_on"], rec["expires_on"], rec["status"],
            rec.get("note", ""), rec["_file"], body, json.dumps(clean, ensure_ascii=False, sort_keys=True)))
        if mode == "fts5":
            conn.execute("INSERT INTO fts (id, body) VALUES (?, ?)", (rec["id"], body))
    conn.executemany("INSERT INTO meta VALUES (?, ?)", [
        ("mode", mode), ("fingerprint", ns["data_fingerprint"](data_dir)),
        ("count", str(len(records))), ("sqlite_version", sqlite3.sqlite_version)])
    conn.commit()
    conn.row_factory = sqlite3.Row
    return conn


def _open_vfs() -> Tuple[VFS, dict]:
    reader = Reader()
    info = installed()
    manifest = json.loads(reader.decrypt(MANIFEST_ID))
    return VFS(reader, manifest), info


def cmd_run(args: argparse.Namespace) -> int:
    vfs, info = _open_vfs()
    meta = info["items"].get(args.item)
    rel = next((f for f, ids in vfs.files.items() if ids == [args.item]), None)
    if meta is None or meta["kind"] != "py" or rel is None:
        raise TcError(f"{args.item} 不是可以執行的工具項目（用 tc.py index 查「檢查腳本」「小工具範本」）。", EXIT_USAGE)
    print(LICENSE_REMINDER.format(author=AUTHOR, licensee=info["licensee"], wm=info["wm"]), file=sys.stderr)
    rest = list(args.args)
    if rest[:1] == ["--"]:
        rest = rest[1:]
    return vfs.run_main(rel, rest)


def cmd_legal(args: argparse.Namespace) -> int:
    args.item = "tool-legal"
    if "build" in args.args:
        print("（保護模式：法規索引每次查詢時在記憶體裡建立，不寫檔；下面的「位置」只是名義上的路徑。）", file=sys.stderr)
    return cmd_run(args)


# ---------------------------------------------------------------- leak-check

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vault"}
MAX_BYTES = 2_000_000
KEY_PATTERNS = [
    ("age 私鑰", re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{20,}")),
    ("SSH 私鑰", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----")),
    ("task-coach 授權檔", re.compile(r'"type"\s*:\s*"task-coach-license"')),
    ("加密的金鑰包裝", re.compile(r"-----BEGIN AGE ENCRYPTED FILE-----")),
]
WM_RE = re.compile(r"tc-wm:[A-Za-z0-9_-]{2,32}:[0-9a-f]{12}")
SECRET_NAMES = ("*.agekey", "*.license", "license-secret", "device-key.json")


class LeakScanner:
    def __init__(self) -> None:
        self.fp_key: Optional[bytes] = None
        self.fps: set = set()
        try:
            installed()
            self.fp_key = fingerprint_key(stored_secret())
            self.fps = set((VAULT / "fingerprints.txt").read_text(encoding="ascii").split())
        except (TcError, OSError):
            self.fp_key = None

    def scan_text(self, text: str) -> List[str]:
        found = []
        for label, rx in KEY_PATTERNS:
            if rx.search(text):
                found.append(label)
        if WM_RE.search(text):
            found.append("技能浮水印（tc-wm）")
        if self.fp_key:
            hits = {n for n in fingerprint_lines(text)
                    if hmac.new(self.fp_key, n.encode("utf-8"), hashlib.sha256).hexdigest()[:32] in self.fps}
            if len(hits) >= 2 or any(len(h) >= 40 for h in hits):
                found.append(f"技能明文片段（{len(hits)} 行和技能內容相同）")
        return found


def cmd_leak_check(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.folder).resolve()
    if not root.is_dir():
        raise TcError(f"找不到資料夾：{root}", EXIT_USAGE)
    scanner = LeakScanner()
    findings: List[str] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(("vault.new", "vault.old"))]
        for name in files:
            p = pathlib.Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(name.lower(), pat) for pat in SECRET_NAMES):
                findings.append(f"{rel}：檔名看起來是授權檔或金鑰")
                continue
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:8192]:
                continue
            for f in scanner.scan_text(data.decode("utf-8", "replace")):
                findings.append(f"{rel}：{f}")
    if args.git_history:
        findings += scan_git_history(root, scanner)
    print("task-coach 外流檢查（leak-check）")
    print(f"資料夾：{root}")
    if scanner.fp_key is None:
        print("（這台電腦沒有安裝授權，只檢查浮水印、金鑰與授權檔；明文片段比對要安裝後才能做。）")
    if findings:
        print(f"發現 {len(findings)} 處：")
        for f in findings:
            print(f"  - {f}")
        print("怎麼處理：把這些內容從專案移除（技能內容只能用 tc.py get 讀到畫面上，不寫進專案）；"
              "若已提交或推送，先停下來告訴使用者，再討論怎麼清除版本紀錄。金鑰或授權檔外流要請作者重新簽發。")
        return EXIT_ERR
    print("結果：沒有發現技能明文、浮水印、金鑰或授權檔。")
    return EXIT_OK


def scan_git_history(root: pathlib.Path, scanner: LeakScanner) -> List[str]:
    git = shutil.which("git")
    if not git:
        return ["（沒有 git，略過版本紀錄檢查）"]
    p = subprocess.run([git, "-C", str(root), "log", "--all", "-p", "--no-color", "--no-ext-diff",
                        "--format=commit %H%n%B"], capture_output=True)
    if p.returncode != 0:
        return []
    found: List[str] = []
    commit, buf = "", []

    def flush() -> None:
        if commit and buf:
            for f in scanner.scan_text("\n".join(buf)):
                found.append(f"版本紀錄 {commit[:10]}：{f}")

    for line in p.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("commit ") and re.fullmatch(r"commit [0-9a-f]{40,64}", line):
            flush()
            commit, buf = line.split()[1], []
        elif line.startswith("+") and not line.startswith("+++"):
            buf.append(line[1:])
        elif not line.startswith(("-", " ", "@@", "diff ", "index ", "new file", "deleted file", "similarity")):
            buf.append(line)  # 提交訊息
    flush()
    return found


# ---------------------------------------------------------------- 命令列

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tc.py", description="task-coach 讀取工具（作者 " + AUTHOR + "）")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="環境檢查＋產生授權申請")
    s.add_argument("--code", help="被授權人代號（英數 2–32 字）")
    s.add_argument("--out", help="授權申請檔要存的位置（預設桌面）")
    s.add_argument("--regenerate", action="store_true",
                   help="既有裝置金鑰不能沿用時才加：重新產生（尚未安裝的授權會作廢；要先取得使用者同意）")
    s = sub.add_parser("install", help="安裝授權")
    s.add_argument("--license", required=True)
    s.add_argument("--key", help=argparse.SUPPRESS)  # 舊版流程的金鑰檔，現在不需要，給了也不使用
    sub.add_parser("status", help="看安裝與授權狀態")
    s = sub.add_parser("index", help="看目錄索引")
    s.add_argument("words", nargs="*")
    s = sub.add_parser("get", help="解開項目，只輸出到畫面")
    s.add_argument("items", nargs="+")
    s.add_argument("--user-requested", action="store_true", help="使用者明確要求時才加（版權自我審查信封）")
    s = sub.add_parser("run", help="在記憶體裡執行工具項目")
    s.add_argument("item")
    s.add_argument("args", nargs=argparse.REMAINDER)
    s = sub.add_parser("legal", help="法規資料庫查詢")
    s.add_argument("args", nargs=argparse.REMAINDER)
    s = sub.add_parser("leak-check", help="檢查專案有沒有技能明文、金鑰、授權檔")
    s.add_argument("folder")
    s.add_argument("--git-history", action="store_true", help="也檢查 git 版本紀錄與提交訊息")
    return p


COMMANDS: Dict[str, Callable[[argparse.Namespace], int]] = {
    "init": cmd_init, "install": cmd_install, "status": cmd_status, "index": cmd_index, "get": cmd_get,
    "run": cmd_run, "legal": cmd_legal, "leak-check": cmd_leak_check,
}


def main(argv: Optional[Sequence[str]] = None) -> int:
    setup_console()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["legal"]:  # 參數原樣交給法規腳本（argparse 的 REMAINDER 接不到開頭的選項）
        args = argparse.Namespace(cmd="legal", args=argv[1:])
    elif argv[:1] == ["run"] and len(argv) >= 2 and not argv[1].startswith("-"):
        args = argparse.Namespace(cmd="run", item=argv[1], args=argv[2:])
    else:
        args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.cmd](args)
    except TcError as e:
        print(str(e), file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
