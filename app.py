"""
番茄小说爬虫 - Python 版本

直接调用示例:
  from app import search, detail, catalog, content

  result = search("逆袭", page=1)
  result = detail("6987241016071818277")
  result = catalog("6987241016071818277")
  result = content("7227111793120772612")
"""

import json
import time
from datetime import datetime

import requests
import urllib3

from gorgon import GorgonSigner

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def search(name: str, page: int = 1) -> dict:
    passback = (page - 1) * 10
    url = (
        f"https://api5-normal-lf.fqnovel.com/reading/bookapi/search/tab/v/"
        f"?aid=1967&app_name=novelapp&channel=0&os_version=0"
        f"&device_platform=android&passback={passback}&query={name}"
        f"&tab_type=3&version_code=58932&update_version_code=58932"
        f"&device_type=1&iid=5"
    )
    response = GorgonSigner.request(url, {
        'method': 'GET',
        'headers': {'User-Agent': 'com.dragon.read'},
    })
    data = json.loads(response)

    books_data = []
    for tab in data.get('search_tabs', []):
        if tab.get('tab_type') == 3 and isinstance(tab.get('data'), list):
            books_data = tab['data']
            break

    formatted = []
    for book in books_data:
        info = (book.get('book_data') or [{}])[0]
        formatted.append({
            'book_id':     info.get('book_id', ''),
            'title':       info.get('book_name', ''),
            'author':      info.get('author', ''),
            'type':        info.get('category', ''),
            'play_cnt':    info.get('read_count', ''),
            'episode_cnt': info.get('serial_count', ''),
            'cover':       info.get('thumb_url', ''),
            'intro':       info.get('abstract', ''),
        })

    return {
        'code': 0,
        'msg':  'success',
        'data': formatted,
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
    response = GorgonSigner.request(url, {
        'method': 'GET',
        'headers': {'User-Agent': 'com.firecrow.read'},
    })
    return json.loads(response)


def catalog(book_id: str) -> dict:
    url = (
        f"https://api-sinfonlineb.fanqiesdk.com/api/novel/book/page/data/v1/"
        f"?sdk_type=3&aid=13&book_id={book_id}"
    )
    response = GorgonSigner.request(url, {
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

    data = result['data']
    publish_time = data.get('publish_time', int(time.time()))
    return {
        'code': 200,
        'msg':  '解析成功',
        'data': {
            'title':   data.get('title', ''),
            'content': data['content'],
            'time':    datetime.fromtimestamp(publish_time).strftime('%Y-%m-%d %H:%M:%S'),
            'type':    'novel',
            'author':  data.get('media_user', {}).get('screen_name', ''),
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
        out = search(sys.argv[2], page)
    elif cmd == 'detail' and len(sys.argv) >= 3:
        out = detail(sys.argv[2])
    elif cmd == 'catalog' and len(sys.argv) >= 3:
        out = catalog(sys.argv[2])
    elif cmd == 'content' and len(sys.argv) >= 3:
        out = content(sys.argv[2])
    else:
        print(f"未知命令: {sys.argv[1]}")
        sys.exit(1)

    print(json.dumps(out, ensure_ascii=False, indent=2))
