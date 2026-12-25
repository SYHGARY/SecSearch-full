# 本次验证结果

验证日期：2026-12-25（Asia/Shanghai）。对象：基于用户上传 SecSearch.zip 整理的 1.1.0 源码。

## 实测环境

| 项目 | 本次环境 |
|---|---|
| 操作系统/架构 | Debian GNU/Linux 13，Linux x86_64 |
| 编译器 | GCC / G++ 14.2.0，C++20，Release |
| CMake | 4.5.1 |
| OpenSSL | 系统 3.5.10 |
| 密码库 | 用户原包自带 OpenHiTLS 静态库；可选 GmSSL 库仅验证编译/加载 |
| MySQL 客户端 | 原包自带客户端静态库与配套头文件，头文件版本 8.0.45 |
| 集成测试数据库 | 临时 MariaDB 11.8.9，绑定本地回环地址；测试结束已停止 |
| 数据 | 测试程序生成的虚构姓名、号码、地址；未使用用户现有数据库 |

MySQL 8 服务端与 Docker 容器没有在本次环境实际运行；MariaDB 上的功能通过不能直接代替这两项部署验证。自带密码库的源代码版本和完整构建参数未得到确认。

## 构建验证

在不使用上传包旧 build/ 的情况下，用以下选项完成构建：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DSECSEARCH_USE_BUNDLED_MYSQL=ON \
  -DSECSEARCH_BUILD_LEGACY_TESTS=ON \
  -DSECSEARCH_BUILD_BENCHMARKS=ON
cmake --build build -j2
```

以下目标均编译及链接通过：SecSearch、secsearch_common、SecSearch_regression、SecSearch_integration、SecSearch_test、SecSearch_SM4test、SecSearch_PerfCompare。可选 GmSSL 程序的动态库能够解析。

## 自动测试

| 测试 | 结果 | 内容 |
|---|---|---|
| regression | 26 项检查通过 | Base64 向量、UTF-8、SM4 边界往返、随机 IV、独立 Tag 轮换、并行顺序、校验失败、回调异常、实例并发、请求 ID 等 |
| integration | 23 项检查通过 | 实际 SQL 检索、重复片段、中文、轮换、完整性、重建、8 并发调用、更新/删除、连接池等待/超时/关闭/生命周期等 |
| CTest 汇总 | 2/2 测试通过，0 项跳过 | 本次显式启用了数据库集成测试 |

CTest 本次运行约 1.36 秒。这个时间包括少量测试数据和人为等待，不代表系统查询延迟或性能基准。

原始输出：[ctest.txt](validation/ctest.txt)。公开日志中的临时工作区路径统一替换为 `<workspace>`，未包含 KEK 内容或真实数据库密码。

## CLI 与事务验证

使用单独的临时空库与随机 KEK，验证：

| 场景 | 结果 |
|---|---|
| 首次启动 | 随机生成三类工作密钥，持久化并加载成功 |
| 插入虚构记录 | 成功 |
| 精确查询姓名 | 返回 1 条正确记录 |
| 重复片段模糊查询手机号 `1111` | 返回 1 条正确记录 |
| 同一 KEK 重启 | 读取已有工作密钥和原记录成功，无重新初始化 |
| 错误 KEK | 启动失败；前后 key_config 内容一致，没有覆盖原密钥 |
| 菜单 EOF | 正常退出，无无限菜单循环 |
| 强制倒排索引写入失败 | 在临时库创建拒绝插入的测试触发器；插入报错，主表记录数不增加；之后移除该触发器 |

对应记录：

- [cli-first-run.txt](validation/cli-first-run.txt)
- [cli-restart.txt](validation/cli-restart.txt)
- [cli-wrong-kek.txt](validation/cli-wrong-kek.txt)
- [cli-transaction-rollback.txt](validation/cli-transaction-rollback.txt)

## 其他检查与未验证项

Shell 脚本语法、Compose YAML 解析、静态挂载路径和文档链接已检查；最终 ZIP 排除了构建目录、运行密钥、状态与 .env。

没有执行 Docker 镜像构建/Compose 启动、原交互式综合测试的全部菜单、长时间压力测试、QPS/P95/P99 采样、原性能对比实验、其他 CPU 架构验证或完整生产安全评审。此交付物不包含“吞吐提高某百分比”的实测结论。使用边界与下一步改进已写入 DESIGN.md。
