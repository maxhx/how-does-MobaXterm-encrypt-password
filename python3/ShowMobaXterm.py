#!/usr/bin/env python3
import sys, os, platform, random, base64, itertools, winreg, ctypes, string
from ctypes import wintypes
from Crypto.Hash import SHA512
from Crypto.Cipher import AES

if platform.system().lower() != 'windows':
    print('Please run this script in Windows.')
    sys.exit(-1)


# =====================================================================
# Legacy MobaXterm (<= v24, no master password) crypto, kept for study.
# =====================================================================
class MobaXtermCrypto:

    def __init__(self, SysHostname: bytes, SysUsername: bytes, SessionP: bytes = None):
        self._SysHostname = SysHostname
        self._SysUsername = SysUsername
        self._SessionP = SessionP

    def _KeyCrafter(self, **kargs) -> bytes:
        if kargs.get('ConnHostname') != None and kargs.get('ConnUsername') != None:
            s1 = self._SysUsername + self._SysHostname
            while len(s1) < 20:
                s1 = s1 + s1

            s2 = kargs.get('ConnUsername') + kargs.get('ConnHostname')
            while len(s2) < 20:
                s2 = s2 + s2

            key_space = [
                s1.upper(),
                s2.upper(),
                s1.lower(),
                s2.lower()
            ]
        else:
            s = self._SessionP
            while len(s) < 20:
                s = s + s

            key_space = [
                s.upper(),
                s.upper(),
                s.lower(),
                s.lower()
            ]

        key = bytearray(b'0d5e9n1348/U2+67')
        for i in range(0, len(key)):
            b = key_space[(i + 1) % len(key_space)][i]
            if (b not in key) and (b in b'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/'):
                key[i] = b

        return bytes(key)

    def EncryptPassword(self, Plaintext: bytes, ConnHostname: bytes, ConnUsername: bytes) -> str:
        key = self._KeyCrafter(ConnHostname = ConnHostname, ConnUsername = ConnUsername)

        ct = bytearray()
        for char in Plaintext:
            l = char & 0x0f
            ct.append(key[l])
            key = key[-1:] + key[0:-1]

            h = char >> 4
            ct.append(key[h])
            key = key[-1:] + key[0:-1]

        Ciphertext = bytearray()
        obfuscate_chars = bytes(filter(lambda char: char not in key, b'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/'))
        for char in ct:
            while random.choice([ True, False, False ]) == False:
                Ciphertext.append(random.choice(obfuscate_chars))
            Ciphertext.append(char)
        while random.choice([ True, False, False ]) == False:
            Ciphertext.append(random.choice(obfuscate_chars))

        return Ciphertext.decode()

    def EncryptCredential(self, Plaintext: bytes) -> str:
        key = self._KeyCrafter()

        ct = bytearray()
        for char in Plaintext:
            l = char & 0x0f
            ct.append(key[l])
            key = key[-1:] + key[0:-1]

            h = char >> 4
            ct.append(key[h])
            key = key[-1:] + key[0:-1]

        Ciphertext = bytearray()
        obfuscate_chars = bytes(filter(lambda char: char not in key, b'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/'))
        for char in ct:
            while random.choice([ True, False, False ]) == False:
                Ciphertext.append(random.choice(obfuscate_chars))
            Ciphertext.append(char)
        while random.choice([ True, False, False ]) == False:
            Ciphertext.append(random.choice(obfuscate_chars))

        return Ciphertext.decode()

    def DecryptPassword(self, Ciphertext: str, ConnHostname: bytes, ConnUsername: bytes) -> bytes:
        key = self._KeyCrafter(ConnHostname = ConnHostname, ConnUsername = ConnUsername)

        ct = bytearray()
        for char in Ciphertext.encode('ascii'):
            if char in key:
                ct.append(char)

        if len(ct) % 2 == 0:
            pt = bytearray()
            for i in range(0, len(ct), 2):
                l = key.find(ct[i])
                key = key[-1:] + key[0:-1]
                h = key.find(ct[i + 1])
                key = key[-1:] + key[0:-1]
                assert(l != -1 and h != -1)
                pt.append(16 * h + l)
            return bytes(pt)
        else:
            raise ValueError('Invalid ciphertext.')

    def DecryptCredential(self, Ciphertext: str) -> bytes:
        key = self._KeyCrafter()

        ct = bytearray()
        for char in Ciphertext.encode('ascii'):
            if char in key:
                ct.append(char)

        if len(ct) % 2 == 0:
            pt = bytearray()
            for i in range(0, len(ct), 2):
                l = key.find(ct[i])
                key = key[-1:] + key[0:-1]
                h = key.find(ct[i + 1])
                key = key[-1:] + key[0:-1]
                assert (l != -1 and h != -1)
                pt.append(16 * h + l)
            return bytes(pt)
        else:
            raise ValueError('Invalid ciphertext.')


class MobaXtermCryptoSafe:

    def __init__(self, MasterPassword: bytes):
        self._Key = SHA512.new(MasterPassword).digest()[0:32]

    def EncryptPassword(self, Plaintext: bytes) -> str:
        iv = AES.new(key = self._Key, mode = AES.MODE_ECB).encrypt(b'\x00' * AES.block_size)
        cipher = AES.new(key = self._Key, iv = iv, mode = AES.MODE_CFB, segment_size = 8)
        return base64.b64encode(cipher.encrypt(Plaintext))

    def EncryptCredential(self, Plaintext: bytes) -> str:
        return self.EncryptPassword(Plaintext)

    def DecryptPassword(self, Ciphertext: str) -> bytes:
        iv = AES.new(key = self._Key, mode = AES.MODE_ECB).encrypt(b'\x00' * AES.block_size)
        cipher = AES.new(key = self._Key, iv = iv, mode = AES.MODE_CFB, segment_size = 8)
        return cipher.decrypt(base64.b64decode(Ciphertext))

    def DecryptCredential(self, Ciphertext: str) -> bytes:
        return self.DecryptPassword(Ciphertext)


# =====================================================================
# DPAPI helper: auto-derive the AES key without typing the master password.
# MobaXterm protects its master-password hash with CryptProtectData using
# SessionP as entropy.  The blob lives in the registry sub-key \M or the
# ini [Sesspass] section.
# =====================================================================
class DATA_BLOB(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> DATA_BLOB:
    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def dpapi_unprotect(data: bytes, entropy: bytes) -> bytes:
    pin, pent, pout = _blob(data), _blob(entropy), DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(pin), None, ctypes.byref(pent), None, None, 0, ctypes.byref(pout)):
        raise ctypes.WinError()
    out = ctypes.string_at(pout.pbData, pout.cbData)
    ctypes.windll.kernel32.LocalFree(pout.pbData)
    return out


DPAPI_HEADER = bytes.fromhex('01000000d08c9ddf0115d1118c7a00c04fc297eb')


# =====================================================================
# Config source: registry (installed MobaXterm) or MobaXterm.ini (portable)
# =====================================================================
def _enum_reg_values(root, subkey):
    try:
        k = winreg.OpenKey(root, subkey)
    except OSError:
        return {}
    out = {}
    for i in itertools.count(0):
        try:
            name, val, typ = winreg.EnumValue(k, i)
            out[name] = val
        except OSError:
            break
    return out


def _load_registry_config():
    base = r'Software\Mobatek\MobaXterm'
    try:
        winreg.OpenKey(winreg.HKEY_CURRENT_USER, base)
    except OSError:
        return None

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as k:
        session_p, _ = winreg.QueryValueEx(k, 'SessionP')

    return {
        'source': 'registry',
        'path': 'HKCU\\' + base,
        'session_p': str(session_p),
        'sesspass': _enum_reg_values(winreg.HKEY_CURRENT_USER, base + '\\M'),
        'passwords': _enum_reg_values(winreg.HKEY_CURRENT_USER, base + '\\P'),
        'credentials': _enum_reg_values(winreg.HKEY_CURRENT_USER, base + '\\C'),
    }


def _parse_ini(path):
    sections = {}
    cur = None
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(';'):
                continue
            if line.startswith('[') and line.endswith(']'):
                cur = line[1:-1].strip()
                sections.setdefault(cur, {})
            elif '=' in line and cur is not None:
                k, v = line.split('=', 1)
                sections[cur][k.strip()] = v.strip()
    return sections


def _load_ini_config(path):
    ini = _parse_ini(path)
    return {
        'source': 'ini',
        'path': path,
        'session_p': ini.get('Misc', {}).get('SessionP', ''),
        'sesspass': ini.get('Sesspass', {}),
        'passwords': ini.get('Passwords', {}),
        'credentials': ini.get('Credentials', {}),
    }


_PRUNE_DIRS = {
    'Windows', '$Recycle.Bin', 'System Volume Information', 'Recovery',
    'Program Files', 'Program Files (x86)', 'node_modules', '.git',
    'AppData', 'python', 'venv', '.venv',
}


def _search_portable_ini(max_dirs=30000):
    """Look for MobaXterm.ini next to a portable MobaXterm.exe (bounded search)."""
    roots = [d + ':\\' for d in string.ascii_uppercase if os.path.isdir(d + ':\\')]
    visited = 0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            visited += 1
            if visited > max_dirs:
                dirnames[:] = []
                continue
            depth = dirpath[len(root):].count(os.sep)
            if depth >= 3:
                dirnames[:] = []
                continue
            dirnames[:] = [x for x in dirnames if x not in _PRUNE_DIRS]
            if 'MobaXterm.ini' in filenames:
                return os.path.join(dirpath, 'MobaXterm.ini')
    return None


def load_config(ini_override=None):
    if ini_override:
        if os.path.isfile(ini_override):
            return _load_ini_config(ini_override)
        raise FileNotFoundError('Ini file not found: %s' % ini_override)

    cfg = _load_registry_config()
    if cfg is not None:
        return cfg

    env = os.environ.get('MOBAXTERM_INI')
    cands = []
    if env and os.path.isfile(env):
        cands.append(env)
    cands.append(os.path.join(os.environ.get('APPDATA', ''), 'MobaXterm', 'MobaXterm.ini'))
    cands.append(os.path.join(os.path.abspath('.'), 'MobaXterm.ini'))
    cands.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'MobaXterm.ini'))
    for p in cands:
        if os.path.isfile(p):
            return _load_ini_config(p)

    p = _search_portable_ini()
    if p:
        return _load_ini_config(p)
    return None


# =====================================================================
# Key derivation + decryption (handles v25+ '_@' inline-IV and <=v24 fixed-IV)
# =====================================================================
def derive_key(cfg, master_password=None):
    """Return (key, description)."""
    if master_password is not None:
        return SHA512.new(master_password.encode('utf-8')).digest()[:32], 'master-password'
    sp = str(cfg['session_p'])
    for name, val in cfg['sesspass'].items():
        try:
            tail = base64.b64decode(val)
            master_hash = dpapi_unprotect(DPAPI_HEADER + tail, sp.encode('utf-8'))
            return base64.b64decode(master_hash)[:32], 'DPAPI (%s)' % name
        except Exception:
            continue
    return None, None


def decrypt_stored(key, stored):
    """Decrypt one stored password/credential string."""
    if stored.startswith('_@'):
        # MobaXterm v25+: "_@" + 16-char IV + base64(AES-256-CFB8 ciphertext)
        iv = stored[2:18].encode('latin1')
        body = base64.b64decode(stored, altchars=b'@_')[15:]
        return AES.new(key, AES.MODE_CFB, iv, segment_size=8).decrypt(body)
    # MobaXterm <= v24: full string, fixed IV = AES-ECB(key, 0)
    ct = base64.b64decode(stored, altchars=b'@_')
    iv = AES.new(key, AES.MODE_ECB).encrypt(b'\x00' * 16)
    return AES.new(key, AES.MODE_CFB, iv, segment_size=8).decrypt(ct)


def _decode(b):
    try:
        return b.decode('utf-8')
    except UnicodeDecodeError:
        return b.decode('latin1')


def main():
    master_password = None
    ini_override = None
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == '--ini':
            i += 1
            if i >= len(args):
                print('--ini requires a path.')
                return 1
            ini_override = args[i]
        elif args[i].startswith('-'):
            print('Unknown option: %s' % args[i])
            return 1
        else:
            master_password = args[i]
        i += 1

    try:
        cfg = load_config(ini_override)
    except FileNotFoundError as e:
        print('[!] %s' % e)
        return 1

    if cfg is None:
        print('[!] Cannot locate MobaXterm configuration.')
        print('    Pass the ini file explicitly:  ShowMobaXterm.py --ini <path-to-MobaXterm.ini>')
        return 1

    print('[+] Config source: %s  (%s)' % (cfg['source'], cfg['path']))

    key, how = derive_key(cfg, master_password)
    if key is None:
        print('[!] Could not auto-derive the AES key (DPAPI) and no master password was given.')
        print('    Run again with your MobaXterm master password:  ShowMobaXterm.py <master_password>')
        return 1
    print('[+] AES key derived via: %s' % how)

    credentials = cfg['credentials']
    if credentials:
        print('Credentials'.center(48, '-'))
        for name, val in credentials.items():
            user, _, enc = val.partition(':')
            try:
                pw = _decode(decrypt_stored(key, enc))
                print('[*] Name:     %s' % name)
                print('[*] Username: %s' % user)
                print('[*] Password: %s' % pw)
                print('')
            except Exception as e:
                print('[*] Name:     %s' % name)
                print('[*] (failed to decrypt: %s)' % e)
                print('')

    passwords = cfg['passwords']
    if passwords:
        print('Passwords'.center(48, '-'))
        for name, val in passwords.items():
            try:
                pw = _decode(decrypt_stored(key, val))
                print('[*] Name:     %s' % name)
                print('[*] Password: %s' % pw)
                print('')
            except Exception as e:
                print('[*] Name:     %s' % name)
                print('[*] (failed to decrypt: %s)' % e)
                print('')

    return 0


if __name__ == '__main__':
    sys.exit(main())
