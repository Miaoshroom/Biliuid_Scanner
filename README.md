# Biliuid

随便搞得 B 站 UID 扫描工具，可以按 UID 位数、范围和连号规则筛选候选 UID，低频请求公开 API 读取账号昵称、等级、关注数和粉丝数，并只把疑似“大小写字母 + 数字混合乱码昵称”的目标账号追加到 CSV

## 运行

推荐用项目里的 Python 3.12 虚拟环境运行：

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py --config config.toml --dry-run
.venv/bin/python main.py --config config.toml
```

`--dry-run` 只展示本次将扫描的 UID，不会联网，也不会写入数据库或 CSV。去掉 `--dry-run` 后才会开始低频请求公开接口

依赖在 `requirements.txt`

## 配置

配置文件使用 `config.toml`：

里面自带说明。常用项包括：

- `require_level_zero`：是否要求命中账号必须是 Lv0
- `profile_api`：公开资料接口，`card` 为旧接口，`space_info` 为 `/x/space/acc/info`
- `worker_threads`：小并发 worker 数，程序限制为 1-4
- `max_requests_per_second`：所有 worker 共享的全局请求上限
- `retry_backoff_seconds`：遇到平台拦截码后等待多久再重试同一个 UID
- `require_following_zero`：是否要求关注数为 0
- `require_follower_zero`：是否要求粉丝数为 0
- `scanned_db`：扫描记录 SQLite 数据库，默认 `scanned.sqlite`
- `export_scanned_csv`：运行结束时是否导出人类可读扫描记录
- `scanned_csv`：扫描记录导出文件，默认 `scanned.csv`
- `min_suspicious_name_length` / `max_suspicious_name_length`：疑似乱码昵称长度范围
- `min_alnum_ratio`：昵称中 ASCII 字母和数字的最低占比

## 输出

命中结果会追加写入 `output_csv`，默认是 `output.csv`。CSV 使用 `utf-8-sig` 编码，表头固定为：

```csv
uid,nickname
```

启动时程序会读取已有 CSV，避免重复写入同一个 UID

## 爬取记录

只要某个 UID 的请求正常完成，就会立刻写入 `scanned_db`。数据库表为 `scanned_accounts`，核心字段包括：

```csv
uid,nickname,level,following,follower,completed,matched,reason,scanned_at
```

下次运行会直接用 SQLite 判断 UID 是否扫过，不需要启动时读取巨大 TXT 或 CSV

如果 `export_scanned_csv = true`，程序结束时会导出 `scanned_csv`，默认 `scanned.csv`，表头为：

```csv
uid,nickname,level,following,follower,matched,reason,scanned_at
```

网络超时、连接失败、平台限制等没有完成的请求不会记录，留到下次重试
