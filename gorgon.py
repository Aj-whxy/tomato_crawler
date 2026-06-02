"""
GorgonSigner — 字节系 App 四神签名算法

封装了生成以下请求头所需的全部算法：
  X-Gorgon / X-Khronos / X-Ss-Req-Ticket
  X-Argus
  X-Ladon

对外主要接口：
  GorgonSigner.sign(params, ...)   -> dict  生成签名头字典
  GorgonSigner.request(url, ...)   -> str   发出已签名的 HTTP 请求并返回响应文本
"""

import base64
import hashlib
import os
import random
import struct
import time
from urllib.parse import unquote

import requests
import urllib3
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ---------------------------------------------------------------------------
# 内部常量
# ---------------------------------------------------------------------------

_MASK64 = 0xFFFFFFFFFFFFFFFF

_GORGON_KEY = [
    0xDF, 0x77, 0xB9, 0x40, 0xB9, 0x9B, 0x84, 0x83,
    0xD1, 0xB9, 0xCB, 0xD1, 0xF7, 0xC2, 0xB9, 0x85,
    0xC3, 0xD0, 0xFB, 0xC3,
]

_ARGUS_SIGN_KEY = bytes.fromhex(
    'ac1adaae95a7af94a5114ab3b3a97dd80050aa0a39314c40528caec95256c28c'
)
_ARGUS_SM3_OUTPUT = bytes.fromhex(
    'fc78e0a9657a0c748ce51559903ccf03510e51d3cff232d71343e88a321c5304'
)

_SIMON_ZSEQ = 0x3DC94C3A046D678B


# ---------------------------------------------------------------------------
# 辅助数据结构
# ---------------------------------------------------------------------------

class _ProtoBytes:
    """Protobuf 中表示原始字节字段的包装类型。"""
    __slots__ = ('data',)

    def __init__(self, data: bytes):
        self.data = data


# ---------------------------------------------------------------------------
# U64 算术（模拟 64 位无符号整数）
# ---------------------------------------------------------------------------

class _U64:
    @staticmethod
    def from_int(v) -> int:
        if isinstance(v, int):
            return v & _MASK64
        if isinstance(v, str):
            base = 16 if v.startswith(('0x', '0X')) else 10
            return int(v, base) & _MASK64
        raise TypeError(f'Unsupported U64 input: {type(v)}')

    @staticmethod
    def from_bytes_le(b: bytes) -> int:
        b = b.ljust(8, b'\x00')[:8]
        result = 0
        for i in range(7, -1, -1):
            result = result * 256 + b[i]
        return result & _MASK64

    @staticmethod
    def to_bytes_le(a: int) -> bytes:
        a &= _MASK64
        out = bytearray(8)
        for i in range(8):
            out[i] = a & 0xFF
            a >>= 8
        return bytes(out)

    @staticmethod
    def add(a: int, b: int) -> int: return (a + b) & _MASK64

    @staticmethod
    def xor(a: int, b: int) -> int: return (a ^ b) & _MASK64

    @staticmethod
    def and_(a: int, b: int) -> int: return (a & b) & _MASK64

    @staticmethod
    def not_(a: int) -> int: return (~a) & _MASK64

    @staticmethod
    def rol(a: int, n: int) -> int:
        n %= 64
        if n == 0:
            return a & _MASK64
        return (((a << n) & _MASK64) | ((a & _MASK64) >> (64 - n))) & _MASK64

    @staticmethod
    def ror(a: int, n: int) -> int:
        n %= 64
        if n == 0:
            return a & _MASK64
        return (((a & _MASK64) >> n) | ((a << (64 - n)) & _MASK64)) & _MASK64

    @staticmethod
    def bit(a: int, pos: int) -> int:
        return 1 if (a >> pos) & 1 else 0


# ---------------------------------------------------------------------------
# SM3 国密哈希
# ---------------------------------------------------------------------------

class _SM3:
    @staticmethod
    def _rol(a: int, k: int) -> int:
        k %= 32
        a &= 0xFFFFFFFF
        if k == 0:
            return a
        return ((a << k) & 0xFFFFFFFF) | ((a & 0xFFFFFFFF) >> (32 - k))

    @classmethod
    def _p0(cls, x): return (x ^ cls._rol(x, 9)  ^ cls._rol(x, 17)) & 0xFFFFFFFF
    @classmethod
    def _p1(cls, x): return (x ^ cls._rol(x, 15) ^ cls._rol(x, 23)) & 0xFFFFFFFF

    @staticmethod
    def _ff(x, y, z, j):
        if j < 16:
            return (x ^ y ^ z) & 0xFFFFFFFF
        return ((x & y) | (x & z) | (y & z)) & 0xFFFFFFFF

    @staticmethod
    def _gg(x, y, z, j):
        if j < 16:
            return (x ^ y ^ z) & 0xFFFFFFFF
        return ((x & y) | ((~x) & z)) & 0xFFFFFFFF

    @classmethod
    def _cf(cls, v, block, tj):
        w = []
        for i in range(16):
            base = i * 4
            b0 = block[base]     if base     < len(block) else 0
            b1 = block[base + 1] if base + 1 < len(block) else 0
            b2 = block[base + 2] if base + 2 < len(block) else 0
            b3 = block[base + 3] if base + 3 < len(block) else 0
            w.append((
                ((b0 & 0xFF) << 24) | ((b1 & 0xFF) << 16) |
                ((b2 & 0xFF) << 8)  |  (b3 & 0xFF)
            ) & 0xFFFFFFFF)

        for j in range(16, 68):
            w16 = w[j - 16] if j - 16 < len(w) else 0
            w9  = w[j - 9]  if j - 9  < len(w) else 0
            w3  = w[j - 3]  if j - 3  < len(w) else 0
            w13 = w[j - 13] if j - 13 < len(w) else 0
            w6  = w[j - 6]  if j - 6  < len(w) else 0
            w.append((
                cls._p1((w16 ^ w9 ^ cls._rol(w3, 15)) & 0xFFFFFFFF) ^
                cls._rol(w13, 7) ^ w6
            ) & 0xFFFFFFFF)

        w1 = [(w[j] ^ w[j + 4]) & 0xFFFFFFFF for j in range(64)]
        a, b, c, d, e, f, g, h = v

        for j in range(64):
            ss1 = cls._rol(
                (cls._rol(a, 12) + e + cls._rol(tj[j], j)) & 0xFFFFFFFF, 7
            )
            ss2 = (ss1 ^ cls._rol(a, 12)) & 0xFFFFFFFF
            tt1 = (cls._ff(a, b, c, j) + d + ss2 + w1[j]) & 0xFFFFFFFF
            tt2 = (cls._gg(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF
            d = c
            c = cls._rol(b, 9)
            b = a
            a = tt1
            h = g
            g = cls._rol(f, 19)
            f = e
            e = cls._p0(tt2)

        return [
            (a ^ v[0]) & 0xFFFFFFFF, (b ^ v[1]) & 0xFFFFFFFF,
            (c ^ v[2]) & 0xFFFFFFFF, (d ^ v[3]) & 0xFFFFFFFF,
            (e ^ v[4]) & 0xFFFFFFFF, (f ^ v[5]) & 0xFFFFFFFF,
            (g ^ v[6]) & 0xFFFFFFFF, (h ^ v[7]) & 0xFFFFFFFF,
        ]

    @classmethod
    def hash(cls, msg: bytes) -> bytes:
        iv = [1937774191, 1226093241, 388252375, 3666478592,
              2842636476, 372324522, 3817729613, 2969243214]
        tj = [2043430169] * 16 + [2055708042] * 48

        data = list(msg)
        length = len(data)
        data.append(0x80)
        while (len(data) % 64) != 56:
            data.append(0x00)

        bit_len = length * 8
        for i in range(7, -1, -1):
            data.append((bit_len >> (i * 8)) & 0xFF)

        v = iv[:]
        for i in range(len(data) // 64):
            v = cls._cf(v, data[i * 64:(i + 1) * 64], tj)

        return b''.join(struct.pack('>I', word & 0xFFFFFFFF) for word in v)


# ---------------------------------------------------------------------------
# Simon 轻量级分组密码（128/256 变体）
# ---------------------------------------------------------------------------

class _Simon:
    @staticmethod
    def _key_expansion(key: list) -> list:
        for i in range(4, 72):
            tmp = _U64.ror(key[i - 1], 3)
            tmp = _U64.xor(tmp, key[i - 3])
            tmp = _U64.xor(tmp, _U64.ror(tmp, 1))
            bit = _U64.bit(_U64.from_int(_SIMON_ZSEQ), (i - 4) % 62) ^ 3
            key[i] = _U64.xor(_U64.xor(_U64.not_(key[i - 4]), tmp), _U64.from_int(bit))
        return key

    @classmethod
    def encrypt(cls, pt: list, k: list, c: int = 0) -> list:
        key = [_U64.from_int(0)] * 72
        for i in range(min(4, len(k))):
            key[i] = k[i]
        key = cls._key_expansion(key)

        x_i  = pt[0] if pt else _U64.from_int(0)
        x_i1 = pt[1] if len(pt) > 1 else _U64.from_int(0)

        for i in range(72):
            tmp = x_i1
            if c == 1:
                f = _U64.rol(x_i1, 1)
            else:
                f = _U64.and_(_U64.rol(x_i1, 1), _U64.rol(x_i1, 8))
            x_i1 = _U64.xor(_U64.xor(_U64.xor(x_i, f), _U64.rol(x_i1, 2)), key[i])
            x_i = tmp

        return [x_i, x_i1]


# ---------------------------------------------------------------------------
# Protobuf 最小编码器
# ---------------------------------------------------------------------------

class _Protobuf:
    @staticmethod
    def _write_varint(vint: int) -> bytes:
        vint &= 0xFFFFFFFF
        result = b''
        while vint > 0x80:
            result += bytes([(vint & 0x7F) | 0x80])
            vint >>= 7
        return result + bytes([vint & 0x7F])

    @classmethod
    def encode(cls, data: dict) -> bytes:
        writer = b''
        for k, v in data.items():
            idx = int(k)
            if isinstance(v, int):
                writer += cls._write_varint((idx << 3) | 0)
                writer += cls._write_varint(v)
            elif isinstance(v, _ProtoBytes):
                writer += cls._write_varint((idx << 3) | 2)
                writer += cls._write_varint(len(v.data))
                writer += v.data
            elif isinstance(v, str):
                enc = v.encode('utf-8')
                writer += cls._write_varint((idx << 3) | 2)
                writer += cls._write_varint(len(enc))
                writer += enc
            elif isinstance(v, dict):
                enc = cls.encode(v)
                writer += cls._write_varint((idx << 3) | 2)
                writer += cls._write_varint(len(enc))
                writer += enc
            else:
                raise TypeError(f'Unsupported protobuf field type: {type(v)}')
        return writer


# ---------------------------------------------------------------------------
# GorgonSigner — 对外暴露的签名类
# ---------------------------------------------------------------------------

class GorgonSigner:
    """
    字节系 App 四神签名算法封装。

    所有方法均为静态/类方法，无需实例化即可使用：

        headers = GorgonSigner.sign(params, aid=1967)
        body    = GorgonSigner.request(url, {'method': 'GET', 'headers': {...}})
    """

    # ------------------------------------------------------------------
    # 公开接口
    # ------------------------------------------------------------------

    @staticmethod
    def sign(
        params: str,
        x_ss_stub: str = None,
        sec_device_id: str = '',
        cookie: str = None,
        aid: int = 1967,
        license_id: int = 1611921764,
        sdk_version_str: str = 'v04.04.05-ov-android',
        sdk_version: int = 134744640,
        platform: int = 0,
        unix: int = None,
    ) -> dict:
        """
        生成完整签名头字典。

        返回键：x-ss-req-ticket, x-khronos, x-gorgon, x-ladon, x-argus
        """
        if unix is None:
            unix = int(time.time())

        headers = GorgonSigner._calc_gorgon(params, unix, x_ss_stub, cookie)
        headers['x-ladon'] = GorgonSigner._ladon(unix, license_id, aid)
        headers['x-argus'] = GorgonSigner._argus(
            queryhash=params,
            stub=x_ss_stub,
            timestamp=unix,
            aid=aid,
            license_id=license_id,
            platform=platform,
            sec_device_id=sec_device_id,
            sdk_version=sdk_version_str,
            sdk_version_int=sdk_version,
        )
        return headers

    @staticmethod
    def request(url: str, options: dict = None) -> str:
        """
        发出带 Gorgon 签名的 HTTP 请求，返回响应文本。

        options 支持的键：
          method  : 'GET' 或 'POST'（默认 'GET'）
          headers : dict，自定义请求头
          body    : str，POST 请求体
          aid     : int，覆盖从 URL 自动提取的 aid
        """
        if options is None:
            options = {}

        method  = options.get('method', 'GET').upper()
        headers = dict(options.get('headers', {}))
        aid     = options.get('aid', 1967)
        params  = ''

        if method == 'POST' and options.get('body'):
            params = options['body']
            headers['x-ss-stub'] = hashlib.md5(params.encode()).hexdigest()
        else:
            parts  = url.split('?', 1)
            params = parts[1] if len(parts) > 1 else ''
            if 'aid=' in params:
                qs = GorgonSigner._parse_qs(params)
                if qs.get('aid', '').isdigit():
                    aid = int(qs['aid'])

        x_ss_stub = headers.get('x-ss-stub') or headers.get('X-Ss-Stub')
        cookie    = headers.get('Cookie') or headers.get('cookie')

        sign_headers = GorgonSigner.sign(params, x_ss_stub, '', cookie, aid)
        headers.pop('x-ss-stub', None)
        headers.pop('X-Ss-Stub', None)

        for k, v in sign_headers.items():
            headers[GorgonSigner._header_case(k)] = v

        resp = requests.request(
            method=method,
            url=url,
            headers=headers,
            data=options.get('body', '').encode() if method == 'POST' else None,
            timeout=30,
            verify=False,
        )
        return resp.text

    # ------------------------------------------------------------------
    # Gorgon 签名
    # ------------------------------------------------------------------

    @staticmethod
    def _calc_gorgon(params: str, unix: int, x_ss_stub=None, cookies=None) -> dict:
        stub = x_ss_stub or '0' * 32
        base = hashlib.md5(params.encode()).hexdigest() + stub
        base += hashlib.md5(cookies.encode()).hexdigest() if cookies else '0' * 32

        length = 0x14
        param_list = []
        for i in range(0, 12, 4):
            temp = base[8 * i: 8 * i + 32]
            for j in range(4):
                hex_str = temp[j * 2: j * 2 + 2] or '00'
                param_list.append(int(hex_str, 16))

        param_list.extend([0x0, 0x6, 0xB, 0x1C])
        param_list += [
            (unix & 0xFF000000) >> 24,
            (unix & 0x00FF0000) >> 16,
            (unix & 0x0000FF00) >> 8,
            (unix & 0x000000FF),
        ]
        while len(param_list) < length:
            param_list.append(0)
        param_list = param_list[:length]

        eor = [(param_list[i] ^ _GORGON_KEY[i]) & 0xFF for i in range(length)]
        for i in range(length):
            c = GorgonSigner._reverse_byte(eor[i])
            d = eor[(i + 1) % length]
            e = (c ^ d) & 0xFF
            f = GorgonSigner._rbit(e)
            eor[i] = ((f ^ 0xFFFFFFFF) ^ length) & 0xFF

        result = ''.join(format(v & 0xFF, '02x') for v in eor)
        return {
            'x-ss-req-ticket': str(unix * 1000),
            'x-khronos':       str(unix),
            'x-gorgon':        '0404b0d30000' + result,
        }

    # ------------------------------------------------------------------
    # Ladon 加密
    # ------------------------------------------------------------------

    @staticmethod
    def _ladon(khronos: int, lc_id: int = 1611921764, aid: int = 1233,
               rand_bytes: bytes = None) -> str:
        if rand_bytes is None:
            rand_bytes = os.urandom(4)
        if len(rand_bytes) != 4:
            raise ValueError('rand_bytes must be exactly 4 bytes')

        data     = f'{khronos}-{lc_id}-{aid}'
        md5hex   = hashlib.md5(rand_bytes + str(aid).encode()).hexdigest()
        hw       = GorgonSigner._build_hash_words(md5hex)

        size     = len(data)
        new_size = GorgonSigner._padding_size(size)
        buf      = data.encode().ljust(new_size, b'\x00')
        buf      = GorgonSigner._pad_buffer(buf, size, new_size, 16)

        output = b''
        for i in range(new_size // 16):
            block = buf[i * 16:(i + 1) * 16]
            d0 = _U64.from_bytes_le(block[:8])
            d1 = _U64.from_bytes_le(block[8:])
            for j in range(0x22):
                d1 = _U64.xor(hw[j], _U64.add(d0, _U64.ror(d1, 8)))
                d0 = _U64.xor(d1, _U64.ror(d0, 0x3D))
            output += _U64.to_bytes_le(d0) + _U64.to_bytes_le(d1)

        return base64.b64encode(rand_bytes + output).decode()

    # ------------------------------------------------------------------
    # Argus 签名
    # ------------------------------------------------------------------

    @staticmethod
    def _argus(queryhash: str = None, stub: str = None, timestamp: int = None,
               aid: int = 1233, license_id: int = 1611921764, platform: int = 0,
               sec_device_id: str = '', sdk_version: str = 'v04.04.05-ov-android',
               sdk_version_int: int = 134744640, rand_value: int = None) -> str:
        if timestamp is None:
            timestamp = int(time.time())
        if rand_value is None:
            rand_value = random.randint(0, 0x7FFFFFFF)

        qs          = GorgonSigner._parse_qs(queryhash or '')
        device_id   = qs.get('device_id', '')
        version_name = qs.get('version_name', '')

        bean = {
            1:  (0x20200929 << 1) & 0xFFFFFFFF,
            2:  2,
            3:  rand_value,
            4:  str(aid),
            5:  device_id,
            6:  str(license_id),
            7:  version_name,
            8:  sdk_version,
            9:  sdk_version_int,
            10: _ProtoBytes(b'\x00' * 8),
            11: platform,
            12: (timestamp << 1) & 0xFFFFFFFF,
            13: _ProtoBytes(GorgonSigner._bodyhash(stub)),
            14: _ProtoBytes(GorgonSigner._queryhash(queryhash or '')),
            15: {1: 1, 2: 1, 3: 1, 7: 3348294860},
            16: sec_device_id,
            20: 'none',
            21: 738,
            23: {1: 'NX551J', 2: 8196, 4: 2162219008},
            25: 2,
        }
        return GorgonSigner._encrypt_argus(bean)

    @staticmethod
    def _encrypt_argus(bean: dict) -> str:
        protobuf = GorgonSigner._pkcs7_pad(_Protobuf.encode(bean), 16)
        new_len  = len(protobuf)

        key_list = [_U64.from_bytes_le(_ARGUS_SM3_OUTPUT[i * 8:(i + 1) * 8]) for i in range(4)]

        enc_pb = b''
        for i in range(new_len // 16):
            block = protobuf[i * 16:(i + 1) * 16]
            pt = [_U64.from_bytes_le(block[:8]), _U64.from_bytes_le(block[8:])]
            ct = _Simon.encrypt(pt, key_list)
            enc_pb += _U64.to_bytes_le(ct[0]) + _U64.to_bytes_le(ct[1])

        b_buf = GorgonSigner._encrypt_enc_pb(
            b'\xF2\xF7\xFC\xFF\xF2\xF7\xFC\xFF' + enc_pb, new_len + 8
        )
        b_buf = b'\xA6\x6E\xAD\x9F\x77\x01\xD0\x0C\x18' + b_buf + b'ao'

        aes_key = hashlib.md5(_ARGUS_SIGN_KEY[:16]).digest()
        iv      = hashlib.md5(_ARGUS_SIGN_KEY[16:]).digest()
        plain   = GorgonSigner._pkcs7_pad(b_buf, 16)
        cipher  = AES.new(aes_key, AES.MODE_CBC, iv)

        return base64.b64encode(b'\xF2\x81' + cipher.encrypt(plain)).decode()

    # ------------------------------------------------------------------
    # 哈希辅助
    # ------------------------------------------------------------------

    @staticmethod
    def _bodyhash(stub: str = None) -> bytes:
        if not stub:
            return _SM3.hash(b'\x00' * 16)[:6]
        return _SM3.hash(bytes.fromhex(stub))[:6]

    @staticmethod
    def _queryhash(query: str) -> bytes:
        if not query:
            return _SM3.hash(b'\x00' * 16)[:6]
        return _SM3.hash(query.encode('utf-8'))[:6]

    @staticmethod
    def _build_hash_words(md5hex: str) -> list:
        raw  = md5hex[:32].encode('ascii').ljust(288, b'\x00')
        hw   = [_U64.from_bytes_le(raw[i * 8:(i + 1) * 8]) for i in range(36)]
        temp = list(hw[:4])
        b0   = temp[0]
        b8   = temp[1]
        temp = temp[2:]

        for i in range(0x22):
            x9 = b0
            x8 = _U64.ror(b8, 8)
            x8 = _U64.add(x8, x9)
            x8 = _U64.xor(x8, _U64.from_int(i))
            temp.append(x8)
            x8 = _U64.xor(x8, _U64.ror(x9, 61))
            hw[i + 1] = x8
            b0 = x8
            b8 = temp.pop(0) if temp else _U64.from_int(0)

        return hw

    # ------------------------------------------------------------------
    # 加密工具
    # ------------------------------------------------------------------

    @staticmethod
    def _encrypt_enc_pb(data: bytes, length: int) -> bytes:
        arr = list(data[:length])
        xor = arr[:8]
        while len(xor) < 8:
            xor.append(0)
        for i in range(8, length):
            arr[i] = (arr[i] ^ xor[i % 8]) & 0xFF
        arr.reverse()
        return bytes(arr)

    @staticmethod
    def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
        pad = block - (len(data) % block) or block
        return data + bytes([pad] * pad)

    @staticmethod
    def _padding_size(size: int) -> int:
        mod = size % 16
        return size + (16 - mod) if mod > 0 else size

    @staticmethod
    def _pad_buffer(buf: bytes, data_len: int, buf_size: int, modulus: int) -> bytes:
        pad = modulus - (data_len % modulus)
        if data_len + pad > buf_size:
            return buf
        return buf[:data_len] + bytes([pad] * pad)

    # ------------------------------------------------------------------
    # 字节位操作工具
    # ------------------------------------------------------------------

    @staticmethod
    def _reverse_byte(num: int) -> int:
        s = format(num & 0xFF, '02x')
        return int(s[1] + s[0], 16)

    @staticmethod
    def _rbit(num: int) -> int:
        return int(format(num & 0xFF, '08b')[::-1], 2)

    # ------------------------------------------------------------------
    # 通用工具
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_qs(query: str) -> dict:
        out = {}
        for part in query.split('&'):
            if not part:
                continue
            pieces = part.split('=', 1)
            key = unquote(pieces[0])
            if key not in out:
                out[key] = unquote(pieces[1]) if len(pieces) > 1 else ''
        return out

    @staticmethod
    def _header_case(k: str) -> str:
        return '-'.join(p.capitalize() for p in k.split('-'))
