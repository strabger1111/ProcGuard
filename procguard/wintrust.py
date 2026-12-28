"""Windows Authenticode & Catalog signature verification via ctypes (no subprocess overhead)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import os
import threading
from typing import Dict, Set, Tuple

# Cache keyed by (normalized_path, mtime_ns, size) -> (status, label)
# status in {"signed", "signed_catalog", "unsigned", "untrusted", "unknown", "pending"}
_SIG_CACHE: Dict[Tuple[str, int, int], Tuple[str, str]] = {}
_PENDING_KEYS: Set[Tuple[str, int, int]] = set()
_CACHE_LOCK = threading.Lock()
_SIG_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="SigVerify")


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(GUID)),
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
    0x00AAC56B,
    0xCD44,
    0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOCATION_CHECK_NONE = 0x00000010
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000

ERROR_SUCCESS = 0
TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_PROVIDER_UNKNOWN = 0x800B0001

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_wintrust = None
_kernel32 = None

if os.name == "nt":
    try:
        _wintrust = ctypes.windll.wintrust
        _kernel32 = ctypes.windll.kernel32

        _wintrust.WinVerifyTrust.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(GUID),
            ctypes.POINTER(WINTRUST_DATA),
        ]
        _wintrust.WinVerifyTrust.restype = ctypes.c_long

        _wintrust.CryptCATAdminAcquireContext2.argtypes = [
            ctypes.POINTER(wintypes.HANDLE),
            ctypes.POINTER(GUID),
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        _wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL

        _wintrust.CryptCATAdminReleaseContext.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        _wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL

        _wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
        ]
        _wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL

        _wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        _wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE

        _wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        _wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL

        _kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        _kernel32.CreateFileW.restype = wintypes.HANDLE

        _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        _kernel32.CloseHandle.restype = wintypes.BOOL
    except Exception:
        _wintrust = None


def _check_catalog_signature(path: str) -> bool:
    """Check if file hash is registered in a Windows security catalog (e.g. OS binaries)."""
    if not _wintrust or not _kernel32:
        return False

    h_cat_admin = wintypes.HANDLE()
    h_file = INVALID_HANDLE_VALUE
    try:
        # Try SHA256 first, then fallback to SHA1
        for alg in ("SHA256", "SHA1"):
            h_cat_admin = wintypes.HANDLE()
            ok = _wintrust.CryptCATAdminAcquireContext2(
                ctypes.byref(h_cat_admin), None, alg, None, 0
            )
            if not ok:
                continue
            try:
                h_file = _kernel32.CreateFileW(
                    path,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    0,
                    None,
                )
                if h_file == INVALID_HANDLE_VALUE or not h_file:
                    return False

                hash_len = wintypes.DWORD(0)
                _wintrust.CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin, h_file, ctypes.byref(hash_len), None, 0
                )
                if hash_len.value == 0:
                    continue

                buf = (ctypes.c_ubyte * hash_len.value)()
                if not _wintrust.CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin, h_file, ctypes.byref(hash_len), buf, 0
                ):
                    continue

                cat_info = _wintrust.CryptCATAdminEnumCatalogFromHash(
                    h_cat_admin, buf, hash_len.value, 0, None
                )
                if cat_info:
                    _wintrust.CryptCATAdminReleaseCatalogContext(
                        h_cat_admin, cat_info, 0
                    )
                    return True
            finally:
                if h_file and h_file != INVALID_HANDLE_VALUE:
                    _kernel32.CloseHandle(h_file)
                    h_file = INVALID_HANDLE_VALUE
                if h_cat_admin.value:
                    _wintrust.CryptCATAdminReleaseContext(h_cat_admin, 0)
    except Exception:
        return False
    return False


def _bg_verify(key: Tuple[str, int, int], path: str) -> None:
    try:
        result = _verify_uncached(path)
    except Exception:
        result = ("unknown", "验签异常")
    with _CACHE_LOCK:
        if len(_SIG_CACHE) > 4096:
            _SIG_CACHE.clear()
        _SIG_CACHE[key] = result
        _PENDING_KEYS.discard(key)


def verify_file_signature(path: str, non_blocking: bool = False) -> Tuple[str, str]:
    """Return (status, human_label) for a Windows executable path.

    status: 'signed' | 'signed_catalog' | 'unsigned' | 'untrusted' | 'unknown' | 'pending'
    """
    if not path or not os.path.isfile(path):
        return ("unknown", "路径不可读")

    try:
        st = os.stat(path)
        key = (os.path.normcase(os.path.abspath(path)), st.st_mtime_ns, st.st_size)
    except OSError:
        return ("unknown", "无法访问文件")

    with _CACHE_LOCK:
        cached = _SIG_CACHE.get(key)
        if cached is not None:
            return cached
        if non_blocking:
            if key not in _PENDING_KEYS:
                _PENDING_KEYS.add(key)
                _SIG_EXECUTOR.submit(_bg_verify, key, path)
            return ("pending", "验签中...")

    result = _verify_uncached(path)

    with _CACHE_LOCK:
        if len(_SIG_CACHE) > 4096:
            _SIG_CACHE.clear()
        _SIG_CACHE[key] = result
    return result


def _verify_uncached(path: str) -> Tuple[str, str]:
    if not _wintrust:
        return ("unknown", "不支持验签")

    file_info = WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = path
    file_info.hFile = None
    file_info.pgKnownSubject = None

    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = WTD_UI_NONE
    data.fdwRevocationChecks = WTD_REVOKE_NONE
    data.dwUnionChoice = WTD_CHOICE_FILE
    data.pFile = ctypes.pointer(file_info)
    data.dwStateAction = WTD_STATEACTION_VERIFY
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL

    try:
        res = _wintrust.WinVerifyTrust(
            None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(data)
        )
        # Release state data
        data.dwStateAction = WTD_STATEACTION_CLOSE
        _wintrust.WinVerifyTrust(
            None, ctypes.byref(WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(data)
        )
    except Exception:
        return ("unknown", "验签异常")

    unsigned_val = res & 0xFFFFFFFF
    if unsigned_val == ERROR_SUCCESS:
        return ("signed", "有效数字签名")

    if unsigned_val in (
        TRUST_E_NOSIGNATURE,
        TRUST_E_SUBJECT_FORM_UNKNOWN,
        TRUST_E_PROVIDER_UNKNOWN,
    ):
        if _check_catalog_signature(path):
            return ("signed_catalog", "系统目录签名")
        return ("unsigned", "无数字签名")

    # Signature exists but chain/cert is untrusted or tampered
    if _check_catalog_signature(path):
        return ("signed_catalog", "系统目录签名")
    return ("untrusted", "签名无效/不受信任")
