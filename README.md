# tomato_crawler

番茄小说（某茄）爬虫算法还原 —— Python 版本

完整还原了字节系 App 的四神签名算法（Gorgon / Argus / Ladon），提供书籍搜索、详情、目录、正文四个功能函数。

---

## 项目结构

```
tomato_crawler/
├── gorgon.py         # 四神签名算法封装（GorgonSigner 类）
├── app.py            # 爬虫业务逻辑（search / detail / catalog / content）
├── requirements.txt  # 依赖
├── index (2).php     # 原始 PHP 版本（参考）
└── README.md
```

---

## 环境要求

- Python 3.8+

```bash
pip install -r requirements.txt
```

---

## 使用方式

### 作为模块导入（推荐）

```python
from app import search, detail, catalog, content

result = search("逆袭", page=1)
result = detail("6987241016071818277")
result = catalog("6987241016071818277")
result = content("7227111793120772612")
```

### 命令行直接运行

```bash
python app.py search 逆袭 1
python app.py detail 6987241016071818277
python app.py catalog 6987241016071818277
python app.py content 7227111793120772612
```

---

## 函数说明

### `search(name, page=1)`

搜索书籍，返回格式化列表。

**返回示例：**

```json
{
  "code": 0,
  "msg": "success",
  "data": [
    {
      "book_id": "6987241016071818277",
      "title": "逆袭之路",
      "author": "作者名",
      "type": "都市",
      "play_cnt": 12000000,
      "episode_cnt": 300,
      "cover": "https://...",
      "intro": "简介内容..."
    }
  ],
  "time": "2026-06-02 08:30:00"
}
```

### `detail(book_id)`

获取书籍完整详情，返回原始 JSON。

### `catalog(book_id)`

获取章节目录列表。

### `content(item_id)`

获取章节正文内容。

**返回示例：**

```json
{
  "code": 200,
  "msg": "解析成功",
  "data": {
    "title": "第一章 开始",
    "content": "正文内容...",
    "time": "2024-01-01 12:00:00",
    "type": "novel",
    "author": "作者名"
  }
}
```

---

## GorgonSigner 类（gorgon.py）

所有签名算法封装在 `GorgonSigner` 中，均为静态方法，无需实例化。

### 公开接口

```python
from gorgon import GorgonSigner

# 生成签名头字典
headers = GorgonSigner.sign(
    params,           # URL 查询字符串或 POST body
    x_ss_stub=None,   # POST 时的 MD5 摘要
    cookie=None,      # Cookie 字符串
    aid=1967,         # 应用 ID
)
# 返回: {'x-gorgon': ..., 'x-khronos': ..., 'x-ss-req-ticket': ..., 'x-ladon': ..., 'x-argus': ...}

# 发出已签名的 HTTP 请求
body = GorgonSigner.request(url, {
    'method': 'GET',            # 或 'POST'
    'headers': {'User-Agent': '...'},
    'body': '',                 # POST 时的请求体
    'aid': 1967,                # 可选，覆盖自动提取的 aid
})
```

### 内部算法模块

| 内部类 | 说明 |
|--------|------|
| `_SM3` | 国密 SM3 哈希，生成 query / body 摘要 |
| `_Simon` | Simon 128/256 轻量分组密码，用于 Argus Protobuf 加密 |
| `_Protobuf` | 最小化 Protobuf 编码器，序列化 Argus 数据结构 |
| `_U64` | 64 位无符号整数模拟（加减、位移、旋转等） |

| 私有方法 | 对应头字段 |
|----------|-----------|
| `_calc_gorgon` | `X-Gorgon` / `X-Khronos` / `X-Ss-Req-Ticket` |
| `_argus` | `X-Argus` |
| `_ladon` | `X-Ladon` |
