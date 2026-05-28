"""
番茄小说爬虫 - Python 版本

直接调用示例:
  from app import search, detail, catalog, content

  result = search("逆袭", page=1)
  result = detail("6987241016071818277")
  result = catalog("6987241016071818277")
  result = content("7227111793120772612")
"""

import hashlib
import time
import random
import struct
import base64
import os
import json
from datetime import datetime
from urllib.parse import unquote

import requests
import urllib3
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ===================== U64 Operations =====================

MASK64 = 0xFFFFFFFFFFFFFFFF


def u64(v):
    if isinstance(v, int):
        return v & MASK64
    if isinstance(v, str):
        base = 16 if v.startswith(('0x', '0X')) else 10
        return int(v, base) & MASK64
    raise ValueError(f'Unsupported U64 input type: {type(v)}')


def u64_from_bytes_le(b: bytes) -> int:
    b = b.ljust(8, b'\x00')[:8]
    result = 0
    for i in range(7, -1, -1):
        result = result * 256 + b[i]
    return result & MASK64


def u64_to_bytes_le(a: int) -> bytes:
    a = a & MASK64
    out = bytearray(8)
    for i in range(8):
        out[i] = a & 0xFF
        a >>= 8
    return bytes(out)


def u64_add(a, b): return (a + b) & MASK64
def u64_xor(a, b): return (a ^ b) & MASK64
def u64_and(a, b): return (a & b) & MASK64
def u64_not(a): return (~a) & MASK64


def u64_rol(a, n):
    n %= 64
    if n == 0:
        return a & MASK64
    return (((a << n) & MASK64) | ((a & MASK64) >> (64 - n))) & MASK64


def u64_ror(a, n):
    n %= 64
    if n == 0:
        return a & MASK64
    return (((a & MASK64) >> n) | ((a << (64 - n)) & MASK64)) & MASK64


def u64_bit(a, pos):
    return 1 if (a >> pos) & 1 else 0


# ===================== SM3 Hash =====================

def sm3_rotate_left(a: int, k: int) -> int:
    k %= 32
    a &= 0xFFFFFFFF
    if k == 0:
        return a
    return ((a << k) & 0xFFFFFFFF) | ((a & 0xFFFFFFFF) >> (32 - k))


def sm3_p0(x): return (x ^ sm3_rotate_left(x, 9) ^ sm3_rotate_left(x, 17)) & 0xFFFFFFFF
def sm3_p1(x): return (x ^ sm3_rotate_left(x, 15) ^ sm3_rotate_left(x, 23)) & 0xFFFFFFFF


def sm3_ffj(x, y, z, j):
    if j < 16:
        return (x ^ y ^ z) & 0xFFFFFFFF
    return ((x & y) | (x & z) | (y & z)) & 0xFFFFFFFF


def sm3_ggj(x, y, z, j):
    if j < 16:
        return (x ^ y ^ z) & 0xFFFFFFFF
    return ((x & y) | ((~x) & z)) & 0xFFFFFFFF


def sm3_cf(v, block, tj):
    w = []
    for i in range(16):
        base = i * 4
        b0 = block[base] if base < len(block) else 0
        b1 = block[base + 1] if base + 1 < len(block) else 0
        b2 = block[base + 2] if base + 2 < len(block) else 0
        b3 = block[base + 3] if base + 3 < len(block) else 0
        w.append((
            ((b0 & 0xFF) << 24) | ((b1 & 0xFF) << 16) |
            ((b2 & 0xFF) << 8) | (b3 & 0xFF)
        ) & 0xFFFFFFFF)

    for j in range(16, 68):
        w16 = w[j - 16] if j - 16 < len(w) else 0
        w9  = w[j - 9]  if j - 9  < len(w) else 0
        w3  = w[j - 3]  if j - 3  < len(w) else 0
        w13 = w[j - 13] if j - 13 < len(w) else 0
        w6  = w[j - 6]  if j - 6  < len(w) else 0
        w.append((
            sm3_p1((w16 ^ w9 ^ sm3_rotate_left(w3, 15)) & 0xFFFFFFFF) ^
            sm3_rotate_left(w13, 7) ^ w6
        ) & 0xFFFFFFFF)

    w1 = [(w[j] ^ w[j + 4]) & 0xFFFFFFFF for j in range(64)]

    a, b, c, d, e, f, g, h = v

    for j in range(64):
        ss1 = sm3_rotate_left(
            (sm3_rotate_left(a, 12) + e + sm3_rotate_left(tj[j], j)) & 0xFFFFFFFF, 7
        )
        ss2 = (ss1 ^ sm3_rotate_left(a, 12)) & 0xFFFFFFFF
        tt1 = (sm3_ffj(a, b, c, j) + d + ss2 + w1[j]) & 0xFFFFFFFF
        tt2 = (sm3_ggj(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF
        d = c
        c = sm3_rotate_left(b, 9)
        b = a
        a = tt1
        h = g
        g = sm3_rotate_left(f, 19)
        f = e
        e = sm3_p0(tt2)

    return [
        (a ^ v[0]) & 0xFFFFFFFF, (b ^ v[1]) & 0xFFFFFFFF,
        (c ^ v[2]) & 0xFFFFFFFF, (d ^ v[3]) & 0xFFFFFFFF,
        (e ^ v[4]) & 0xFFFFFFFF, (f ^ v[5]) & 0xFFFFFFFF,
        (g ^ v[6]) & 0xFFFFFFFF, (h ^ v[7]) & 0xFFFFFFFF,
    ]


def sm3_hash(msg: bytes) -> bytes:
    iv = [1937774191, 1226093241, 388252375, 3666478592,
          2842636476, 372324522, 3817729613, 2969243214]
    tj = [2043430169] * 16 + [2055708042] * 48

    data = list(msg)
    length = len(data)
    data.append(0x80)
    while (len(data) % 64) != 56:
        data.append(0x00)

    bit_length = length * 8
    for i in range(7, -1, -1):
        data.append((bit_length >> (i * 8)) & 0xFF)

    v = iv[:]
    for i in range(len(data) // 64):
        block = data[i * 64:(i + 1) * 64]
        v = sm3_cf(v, block, tj)

    return b''.join(struct.pack('>I', word & 0xFFFFFFFF) for word in v)


# ===================== Simon Block Cipher =====================

def simon_key_expansion(key: list) -> list:
    zseq = u64('0x3DC94C3A046D678B')
    for i in range(4, 72):
        tmp = u64_ror(key[i - 1], 3)
        tmp = u64_xor(tmp, key[i - 3])
        tmp = u64_xor(tmp, u64_ror(tmp, 1))
        bit = u64_bit(zseq, (i - 4) % 62) ^ 3
        key[i] = u64_xor(u64_xor(u64_not(key[i - 4]), tmp), u64(bit))
    return key


def simon_enc(pt: list, k: list, c: int = 0) -> list:
    key = [u64(0)] * 72
    for i in range(min(4, len(k))):
        key[i] = k[i]
    key = simon_key_expansion(key)

    x_i  = pt[0] if len(pt) > 0 else u64(0)
    x_i1 = pt[1] if len(pt) > 1 else u64(0)

    for i in range(72):
        tmp = x_i1
        if c == 1:
            f = u64_rol(x_i1, 1)
        else:
            f = u64_and(u64_rol(x_i1, 1), u64_rol(x_i1, 8))
        x_i1 = u64_xor(u64_xor(u64_xor(x_i, f), u64_rol(x_i1, 2)), key[i])
        x_i = tmp

    return [x_i, x_i1]


# ===================== Protobuf Helpers =====================

class ProtoBytes:
    def __init__(self, data: bytes):
        self.data = data


def write_varint(vint: int) -> bytes:
    vint = vint & 0xFFFFFFFF
    result = b''
    while vint > 0x80:
        result += bytes([(vint & 0x7F) | 0x80])
        vint >>= 7
    result += bytes([vint & 0x7F])
    return result


def protobuf_encode(data: dict) -> bytes:
    writer = b''
    for k, v in data.items():
        idx = int(k)
        if isinstance(v, int):
            writer += write_varint((idx << 3) | 0)
            writer += write_varint(v)
        elif isinstance(v, ProtoBytes):
            writer += write_varint((idx << 3) | 2)
            writer += write_varint(len(v.data))
            writer += v.data
        elif isinstance(v, str):
            encoded = v.encode('utf-8')
            writer += write_varint((idx << 3) | 2)
            writer += write_varint(len(encoded))
            writer += encoded
        elif isinstance(v, dict):
            encoded = protobuf_encode(v)
            writer += write_varint((idx << 3) | 2)
            writer += write_varint(len(encoded))
            writer += encoded
        else:
            raise ValueError(f'Unsupported type for protobuf encoding: {type(v)}')
    return writer


# ===================== Gorgon Signing Utilities =====================

def reverse_byte(num: int) -> int:
    tmp = format(num & 0xFF, '02x')
    return int(tmp[1] + tmp[0], 16)


def rbit_algorithm(num: int) -> int:
    return int(format(num & 0xFF, '08b')[::-1], 2)


def pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    pad = block - (len(data) % block)
    if pad == 0:
        pad = block
    return data + bytes([pad] * pad)


def padding_size(size: int) -> int:
    mod = size % 16
    return size + (16 - mod) if mod > 0 else size


def pad_buffer(buffer: bytes, data_length: int, buffer_size: int, modulus: int) -> bytes:
    pad_byte = modulus - (data_length % modulus)
    if data_length + pad_byte > buffer_size:
        return buffer
    return buffer[:data_length] + bytes([pad_byte] * pad_byte)


def parse_qs_first(query: str) -> dict:
    out = {}
    if not query:
        return out
    for part in query.split('&'):
        if not part:
            continue
        pieces = part.split('=', 1)
        key = unquote(pieces[0])
        value = unquote(pieces[1]) if len(pieces) > 1 else ''
        if key not in out:
            out[key] = value
    return out


def get_bodyhash(stub=None) -> bytes:
    if not stub:
        return sm3_hash(b'\x00' * 16)[:6]
    return sm3_hash(bytes.fromhex(stub))[:6]


def get_queryhash(query: str) -> bytes:
    if not query:
        return sm3_hash(b'\x00' * 16)[:6]
    return sm3_hash(query.encode('utf-8'))[:6]


def build_hash_words(md5hex_ascii: str) -> list:
    raw = md5hex_ascii[:32].encode('ascii').ljust(288, b'\x00')
    hash_words = [u64_from_bytes_le(raw[i * 8:(i + 1) * 8]) for i in range(36)]

    temp = list(hash_words[:4])
    buffer_b0 = temp[0]
    buffer_b8 = temp[1]
    temp = temp[2:]

    for i in range(0x22):
        x9 = buffer_b0
        x8 = buffer_b8
        x8 = u64_ror(x8, 8)
        x8 = u64_add(x8, x9)
        x8 = u64_xor(x8, u64(i))
        temp.append(x8)

        x8 = u64_xor(x8, u64_ror(x9, 61))
        hash_words[i + 1] = x8

        buffer_b0 = x8
        buffer_b8 = temp.pop(0) if temp else u64(0)

    return hash_words


def encrypt_enc_pb(data: bytes, length: int) -> bytes:
    arr = list(data[:length])
    xor_array = arr[:8]
    while len(xor_array) < 8:
        xor_array.append(0)
    for i in range(8, length):
        arr[i] = (arr[i] ^ xor_array[i % 8]) & 0xFF
    arr.reverse()
    return bytes(arr)


# ===================== Core Signing Functions =====================

def calculate_gorgon(params: str, unix: int, x_ss_stub=None, cookies=None) -> dict:
    x_ss_stub = x_ss_stub or '0' * 32
    base = hashlib.md5(params.encode()).hexdigest() + x_ss_stub
    if cookies:
        base += hashlib.md5(cookies.encode()).hexdigest()
    else:
        base += '0' * 32

    length = 0x14
    key = [0xDF, 0x77, 0xB9, 0x40, 0xB9, 0x9B, 0x84, 0x83,
           0xD1, 0xB9, 0xCB, 0xD1, 0xF7, 0xC2, 0xB9, 0x85,
           0xC3, 0xD0, 0xFB, 0xC3]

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

    eor = [(param_list[i] ^ key[i]) & 0xFF for i in range(length)]

    for i in range(length):
        c = reverse_byte(eor[i])
        d = eor[(i + 1) % length]
        e = (c ^ d) & 0xFF
        f = rbit_algorithm(e)
        eor[i] = ((f ^ 0xFFFFFFFF) ^ length) & 0xFF

    result = ''.join(format(v & 0xFF, '02x') for v in eor)
    return {
        'x-ss-req-ticket': str(unix * 1000),
        'x-khronos': str(unix),
        'x-gorgon': '0404b0d30000' + result,
    }


def ladon_encrypt(khronos: int, lc_id: int = 1611921764, aid: int = 1233,
                  random_bytes: bytes = None) -> str:
    if random_bytes is None:
        random_bytes = os.urandom(4)
    if len(random_bytes) != 4:
        raise ValueError('random_bytes must be exactly 4 bytes')

    data = f'{khronos}-{lc_id}-{aid}'
    keygen = random_bytes + str(aid).encode()
    md5hex = hashlib.md5(keygen).hexdigest()
    hash_words = build_hash_words(md5hex)

    size = len(data)
    new_size = padding_size(size)
    input_data = data.encode().ljust(new_size, b'\x00')
    input_data = pad_buffer(input_data, size, new_size, 16)

    output = b''
    for i in range(new_size // 16):
        block = input_data[i * 16:(i + 1) * 16]
        data0 = u64_from_bytes_le(block[:8])
        data1 = u64_from_bytes_le(block[8:])
        for j in range(0x22):
            hw = hash_words[j]
            data1 = u64_xor(hw, u64_add(data0, u64_ror(data1, 8)))
            data0 = u64_xor(data1, u64_ror(data0, 0x3D))
        output += u64_to_bytes_le(data0) + u64_to_bytes_le(data1)

    return base64.b64encode(random_bytes + output).decode()


def get_argus_sign(queryhash: str = None, data: str = None, timestamp: int = None,
                   aid: int = 1233, license_id: int = 1611921764, platform: int = 0,
                   sec_device_id: str = '', sdk_version: str = 'v04.04.05-ov-android',
                   sdk_version_int: int = 134744640, rand_value: int = None) -> str:
    if timestamp is None:
        timestamp = int(time.time())
    if rand_value is None:
        rand_value = random.randint(0, 0x7FFFFFFF)

    params = parse_qs_first(queryhash or '')
    device_id = params.get('device_id', '')
    version_name = params.get('version_name', '')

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
        10: ProtoBytes(b'\x00' * 8),
        11: platform,
        12: (timestamp << 1) & 0xFFFFFFFF,
        13: ProtoBytes(get_bodyhash(data)),
        14: ProtoBytes(get_queryhash(queryhash or '')),
        15: {1: 1, 2: 1, 3: 1, 7: 3348294860},
        16: sec_device_id,
        20: 'none',
        21: 738,
        23: {1: 'NX551J', 2: 8196, 4: 2162219008},
        25: 2,
    }

    return encrypt_argus(bean)


def encrypt_argus(xargus_bean: dict) -> str:
    protobuf = pkcs7_pad(protobuf_encode(xargus_bean), 16)
    new_len = len(protobuf)

    sign_key  = bytes.fromhex('ac1adaae95a7af94a5114ab3b3a97dd80050aa0a39314c40528caec95256c28c')
    sm3_output = bytes.fromhex('fc78e0a9657a0c748ce51559903ccf03510e51d3cff232d71343e88a321c5304')

    key_list = [u64_from_bytes_le(sm3_output[i * 8:(i + 1) * 8]) for i in range(4)]

    enc_pb = b''
    for i in range(new_len // 16):
        block = protobuf[i * 16:(i + 1) * 16]
        pt = [u64_from_bytes_le(block[:8]), u64_from_bytes_le(block[8:])]
        ct = simon_enc(pt, key_list)
        enc_pb += u64_to_bytes_le(ct[0]) + u64_to_bytes_le(ct[1])

    b_buffer = encrypt_enc_pb(b'\xF2\xF7\xFC\xFF\xF2\xF7\xFC\xFF' + enc_pb, new_len + 8)
    b_buffer = b'\xA6\x6E\xAD\x9F\x77\x01\xD0\x0C\x18' + b_buffer + b'ao'

    aes_key = hashlib.md5(sign_key[:16]).digest()
    iv = hashlib.md5(sign_key[16:]).digest()
    plain = pkcs7_pad(b_buffer, 16)

    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(plain)

    return base64.b64encode(b'\xF2\x81' + encrypted).decode()


def _to_header_case(k: str) -> str:
    return '-'.join(part.capitalize() for part in k.split('-'))


def sign(params: str, x_ss_stub=None, sec_device_id: str = '', cookie=None,
         aid: int = 1967, license_id: int = 1611921764,
         sdk_version_str: str = 'v04.04.05-ov-android',
         sdk_version: int = 134744640, platform: int = 0,
         unix: int = None) -> dict:
    if unix is None:
        unix = int(time.time())

    gorgon = calculate_gorgon(params, unix, x_ss_stub, cookie)
    gorgon['x-ladon'] = ladon_encrypt(unix, license_id, aid)
    gorgon['x-argus'] = get_argus_sign(
        queryhash=params,
        data=x_ss_stub,
        timestamp=unix,
        aid=aid,
        license_id=license_id,
        platform=platform,
        sec_device_id=sec_device_id,
        sdk_version=sdk_version_str,
        sdk_version_int=sdk_version,
    )
    return gorgon


def gorgon_request(url: str, options: dict = None) -> str:
    if options is None:
        options = {'headers': {}}

    method = options.get('method', 'GET').upper()
    headers = dict(options.get('headers', {}))
    aid = options.get('aid', 1967)
    params = ''

    if method == 'POST' and options.get('body'):
        params = options['body']
        headers['x-ss-stub'] = hashlib.md5(params.encode()).hexdigest()
    else:
        url_parts = url.split('?', 1)
        params = url_parts[1] if len(url_parts) > 1 else ''
        if 'aid=' in params:
            get_params = parse_qs_first(params)
            if get_params.get('aid', '').isdigit():
                aid = int(get_params['aid'])

    x_ss_stub = headers.get('x-ss-stub') or headers.get('X-Ss-Stub')
    cookie = headers.get('Cookie') or headers.get('cookie')

    gorgon_headers = sign(params, x_ss_stub, '', cookie, aid)
    headers.pop('x-ss-stub', None)
    headers.pop('X-Ss-Stub', None)

    for k, v in gorgon_headers.items():
        headers[_to_header_case(k)] = v

    resp = requests.request(
        method=method,
        url=url,
        headers=headers,
        data=options.get('body', '').encode() if method == 'POST' else None,
        timeout=30,
        verify=False,
    )
    return resp.text


# ===================== API Functions =====================

def search(name: str, page: int = 1) -> dict:
    passback = (page - 1) * 10
    url = (
        f"https://api5-normal-lf.fqnovel.com/reading/bookapi/search/tab/v/"
        f"?aid=1967&app_name=novelapp&channel=0&os_version=0"
        f"&device_platform=android&passback={passback}&query={name}"
        f"&tab_type=3&version_code=58932&update_version_code=58932"
        f"&device_type=1&iid=5"
    )
    response = gorgon_request(url, {
        'method': 'GET',
        'headers': {'User-Agent': 'com.dragon.read'},
    })
    data = json.loads(response)

    books_data = []
    for tab in data.get('search_tabs', []):
        if tab.get('tab_type') == 3 and isinstance(tab.get('data'), list):
            books_data = tab['data']
            break

    formatted_books = []
    for book in books_data:
        book_info = (book.get('book_data') or [{}])[0]
        formatted_books.append({
            'book_id':     book_info.get('book_id', ''),
            'title':       book_info.get('book_name', ''),
            'author':      book_info.get('author', ''),
            'type':        book_info.get('category', ''),
            'play_cnt':    book_info.get('read_count', ''),
            'episode_cnt': book_info.get('serial_count', ''),
            'cover':       book_info.get('thumb_url', ''),
            'intro':       book_info.get('abstract', ''),
        })

    return {
        'code': 0,
        'msg':  'success',
        'data': formatted_books,
        'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }


def detail(book_id: str) -> dict:
    url = (
        f"https://api5-normal-sinfonlineb.fqnovel.com/reading/bookapi/detail/v"
        f"?without_video=false&book_id={book_id}&iid=0&device_id=5&ac=wifi"
        f"&channel=43536071a&aid=1967&app_name=novelapp&version_code=71532"
        f"&version_name=7.1.5.32&device_platform=android&os=android&ssmix=a"
        f"&device_type=V2366GA&device_brand=vivo&language=zh&os_api=32"
        f"&os_version=12&manifest_version_code=71532&resolution=900*1600"
        f"&dpi=320&update_version_code=71532&host_abi=armeabi-v7a"
        f"&dragon_device_type=phone&pv_player=71532&compliance_status=0"
        f"&need_personal_recommend=1&player_so_load=1&is_android_pad_screen=0"
    )
    response = gorgon_request(url, {
        'method': 'GET',
        'headers': {'User-Agent': 'com.firecrow.read'},
    })
    return json.loads(response)


def catalog(book_id: str) -> dict:
    url = (
        f"https://api-sinfonlineb.fanqiesdk.com/api/novel/book/page/data/v1/"
        f"?sdk_type=3&aid=13&book_id={book_id}"
    )
    response = gorgon_request(url, {
        'method': 'GET',
        'headers': {'User-Agent': 'com.dragon.read'},
    })
    return json.loads(response)


def content(item_id: str) -> dict:
    url = f"https://m.toutiao.com/i{item_id}/info/v2/"
    headers = {
        'User-Agent':      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                           '(KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36',
        'Accept':          'text/html,application/xhtml+xml,application/xml;q=0.9,'
                           'image/avif,image/webp,image/apng,*/*;q=0.8,'
                           'application/signed-exchange;v=b3;q=0.7',
        'Accept-Language': 'zh-CN,zh;q=0.9',
    }

    result = None
    for _ in range(10):
        try:
            resp = requests.get(url, headers=headers, timeout=30, verify=False)
            if resp.text:
                result = resp.json()
                break
        except Exception:
            time.sleep(1)

    if result is None or 'data' not in result or 'content' not in result.get('data', {}):
        return {'code': 500, 'msg': '解析失败', 'data': None}

    content_data = result['data']
    publish_time = content_data.get('publish_time', int(time.time()))
    return {
        'code': 200,
        'msg':  '解析成功',
        'data': {
            'title':   content_data.get('title', ''),
            'content': content_data['content'],
            'time':    datetime.fromtimestamp(publish_time).strftime('%Y-%m-%d %H:%M:%S'),
            'type':    'novel',
            'author':  content_data.get('media_user', {}).get('screen_name', ''),
        },
    }


if __name__ == '__main__':
    import sys

    if len(sys.argv) < 2:
        print("用法:")
        print("  python app.py search <书名> [页码]")
        print("  python app.py detail <book_id>")
        print("  python app.py catalog <book_id>")
        print("  python app.py content <item_id>")
        sys.exit(0)

    cmd = sys.argv[1]
    if cmd == 'search' and len(sys.argv) >= 3:
        page = int(sys.argv[3]) if len(sys.argv) >= 4 else 1
        result = search(sys.argv[2], page)
    elif cmd == 'detail' and len(sys.argv) >= 3:
        result = detail(sys.argv[2])
    elif cmd == 'catalog' and len(sys.argv) >= 3:
        result = catalog(sys.argv[2])
    elif cmd == 'content' and len(sys.argv) >= 3:
        result = content(sys.argv[2])
    else:
        print(f"未知命令: {cmd}")
        sys.exit(1)

    print(json.dumps(result, ensure_ascii=False, indent=2))
