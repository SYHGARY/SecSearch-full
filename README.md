# SecSearch：支持精确与模糊查询的并发密文检索系统

SecSearch 使用 C++20、MySQL 与 OpenHiTLS，对姓名、手机号、地址进行字段加密存储，在盲索引上检索候选记录，再验证完整性、解密并核对明文。它提供交互式 CLI、连接池和多线程批量解密，适合作为数据库安全与并发处理课程项目。

当前版本为 **1.1.0 整理版**。这是命令行项目；当前没有 HTTP API、前端或网络监听端口。并发能力由底层连接池和解密工作线程提供，CLI 菜单本身逐项执行。性能提升比例需要在指定硬件和数据集上测量，本文不预设吞吐量结论。

## 功能与边界

| 能力 | 当前行为 |
|---|---|
| 精确查询 | 按一个字段等值匹配；HMAC-SM3 盲索引召回，再比较解密明文；支持单字符 |
| 模糊查询 | 按一个字段查连续子串；至少 2 个 UTF-8 字符；支持中文、数字和重复片段 |
| 模糊匹配范围 | 不提供编辑距离、拼音、分词语义或拼写纠错；`%`、`_` 作为普通字符处理 |
| 加密与完整性 | SM4-CBC、随机 IV、PKCS7；HMAC-SM3 验证密文的十六进制表示，验证通过后解密 |
| 并发 | 连接池限时等待、批量读取、默认 4 个解密线程、有界任务队列、按提交顺序返回 |
| 密钥管理 | KEK 文件保护工作密钥；加密/索引/Tag 三类工作密钥独立，多版本保留与轮换 |
| 审计与重建 | CLI 操作审计、解密失败日志、索引重建任务及进度持久化 |
| 查询限制 | 每个 QueryService 实例每秒最多 10 次查询；候选超过 10000 条时报错 |

## 目录导航

| 路径 | 内容 |
|---|---|
| `src/main.cpp` | CLI 入口、初始化、菜单与操作审计 |
| `src/crypto/`、`include/crypto/` | SM4、HMAC-SM3、密钥与编码工具 |
| `src/database/`、`include/database/` | 连接池、DAO、事务、环境配置 |
| `src/query/`、`include/query/` | 精确/模糊查询服务 |
| `src/decrypt/`、`include/decrypt/` | 并行批量解密 |
| `src/audit/`、`include/audit/` | 审计日志与索引重建 |
| `tests/` | 自动回归与数据库集成测试；`legacy/` 保存原交互式综合测试 |
| `benchmarks/` | 原有 OpenHiTLS/GmSSL 性能对比程序，默认不构建 |
| `create_table.sql` | 唯一建库建表脚本，不包含清空数据操作 |
| `docker/`、`Dockerfile`、`docker-compose.yml` | 容器部署 |
| `scripts/` | 初始化本地配置、构建、测试 |
| `lib/`、`include/hitls/`、`include/gmssl/` | 上传包自带的密码库与头文件 |
| `third_party/mysql/` | 原包自带 MySQL 头文件和静态库，显式选择后才使用 |
| `docs/` | 设计说明、测试方法、整理记录与验证结果 |

## 推荐运行：Docker Compose

在 **Linux / WSL2 的 Linux 文件系统**中解压项目，进入项目根目录。自带库为 Linux x86_64，其他架构需要替换相应库。

```bash
bash scripts/init-local.sh
```

脚本创建 `secrets/kek.key`、`state/` 和 `.env`；已有 KEK 会保留。编辑 `.env`，填写两个不同的数据库密码，并将 `LOCAL_UID`、`LOCAL_GID` 填为 `id -u`、`id -g` 的输出。密码中有 `$`、`#` 等特殊字符时，遵循 Compose `.env` 引号规则。不要把配置文件提交到 Git。

```bash
docker compose build
docker compose up -d mysql
docker compose run --rm secsearch
```

首次空库启动会生成随机工作密钥。以后必须使用同一 KEK 及配套数据库；如果加载密钥失败，程序停止启动，避免覆盖已有密钥。不要为已有数据库重新生成 KEK。

菜单功能：1 插入、2 精确查询、3 模糊查询、4 更新、5 删除、6 密钥管理、7 索引重建、0 退出。字段选择：1 姓名、2 手机号、3 地址。

可插入以下虚构演示数据，再分别查询：

| 姓名 | 手机号 | 地址 |
|---|---|---|
| 张三 | 13811111111 | 武汉市洪山区关山大道 |
| 李四 | 13922222222 | 武汉市武昌区 |

精确查询姓名 `张三`；模糊查询地址 `洪山区`、手机号 `1111`。查询是区分大小写、按实际字符进行的，不自动去空白或归一化。

用完保留数据卷：

```bash
docker compose down
```

只有明确要删除数据库时才使用 `docker compose down -v`。数据库卷、`secrets/` 和 `state/` 应一起备份。数据库端口默认不映射到宿主机；容器内直接通过服务名 `mysql` 连接。

## Ubuntu / WSL 原生运行

需要 C++20 编译器、CMake 3.16+、MySQL 8.0 及客户端开发库。建议 Ubuntu 24.04 x86_64。密码库采用上传包所带 OpenHiTLS；它的源代码版本和构建参数未完整提供，其他系统需自行重新构建匹配的依赖。

```bash
sudo apt update
sudo apt install -y build-essential cmake mysql-server mysql-client libmysqlclient-dev libssl-dev openssl zlib1g-dev libzstd-dev
bash scripts/build.sh
sudo service mysql start
mysql -u root -p < create_table.sql
bash scripts/init-local.sh
./build/bin/SecSearch
```

程序会询问数据库地址、用户、密码、库名和端口；库名默认 `secsearch`。原生部署请由管理员建立并授权本地数据库用户，也可在个人实验环境中交互输入管理员账户。不要为方便向局域网开放 root。

或者通过环境变量连接，保留标准输入供菜单操作：

```bash
export SECSEARCH_HOST=127.0.0.1
export SECSEARCH_PORT=3306
export SECSEARCH_USER=secsearch
export SECSEARCH_DB=secsearch
export KEK_FILE="$PWD/secrets/kek.key"
read -rs -p 'Database password: ' SECSEARCH_PASSWORD; echo
export SECSEARCH_PASSWORD
./build/bin/SecSearch
unset SECSEARCH_PASSWORD
```

显式设置 `SECSEARCH_PASSWORD`（允许空值）即启用环境配置模式。KEK 查找顺序：`KEK_FILE` → `$HOME/.secsearch/kek.key` → `/etc/secsearch/kek.key` → `/usr/local/etc/secsearch/kek.key` → `./secrets/kek.key` → `./kek.key` → `./.kek.key`。显式指定的文件失效会直接报错。

默认依赖系统 MySQL 客户端，避免混用不同版本的头文件与库。仅在 Linux x86_64 兼容环境下，可显式选择原包静态客户端：

```bash
bash scripts/build.sh -DSECSEARCH_USE_BUNDLED_MYSQL=ON
```

所有可执行文件均位于 `build/bin/`，不会写到源码根目录。

## 测试与阅读顺序

```bash
bash scripts/test.sh
```

默认运行无需数据库的回归测试；数据库测试在未显式启用时显示 **Skipped**，不等于数据库功能已验证。数据库测试与性能程序会写入数据，仅用于独立测试库。

1. [测试与性能说明](docs/TESTING.md)：集成测试、并发验证及性能测试用法。
2. [系统设计说明](docs/DESIGN.md)：模块职责、查询流程、线程约束、表与密钥关系。
3. [整理与修复记录](docs/CHANGELOG.md)：相对上传版本的改动及保留限制。
4. [本次验证结果](docs/VALIDATION.md)：实测环境、通过项目和未验证项目。
5. [第三方依赖说明](third_party/README.md)：自带库的来源与可移植性边界。

本项目源代码的授权方式由原作者决定；上传包没有完整的独立项目许可证。第三方库遵循各自许可证，重新分发前需要补齐与具体版本对应的授权文件。
