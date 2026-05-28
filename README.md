# tomato_crawler

番茄小说（某茄）爬虫算法还原 —— Python 版本

完整还原了字节系 App 的四神签名算法（Gorgon / Argus / Ladon），并提供书籍搜索、详情、目录、正文四个接口。

---

## 环境要求

- Python 3.8+
- 依赖见 `requirements.txt`

```bash
pip install -r requirements.txt
```

---

## 使用方式

### 作为模块导入（推荐）

```python
from app import search, detail, catalog, content

# 搜索书籍
result = search("逆袭", page=1)

# 获取书籍详情
result = detail("6987241016071818277")

# 获取目录
result = catalog("6987241016071818277")

# 获取正文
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

搜索书籍，返回列表。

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
  "time": "2026-05-28 15:00:00"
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

## 项目结构

```
tomato_crawler/
├── app.py            # Python 主程序（Flask API + 签名算法）
├── requirements.txt  # Python 依赖
├── index (2).php     # 原始 PHP 版本（参考）
└── README.md
```

---

## 核心算法说明

`app.py` 中完整实现了以下签名算法，均为纯 Python 手写，无需外部 native 库：

| 模块 | 说明 |
|------|------|
| **SM3** | 国密哈希算法，用于生成 query/body 哈希摘要 |
| **Simon 分组密码** | 轻量级块加密，用于 Argus 签名的 Protobuf 加密 |
| **Gorgon 签名** | 生成 `X-Gorgon` / `X-Khronos` / `X-Ss-Req-Ticket` 请求头 |
| **Argus 签名** | 生成 `X-Argus` 请求头，内含 Protobuf 序列化 + Simon 加密 + AES-128-CBC |
| **Ladon 加密** | 生成 `X-Ladon` 请求头，用于许可证验证 |
