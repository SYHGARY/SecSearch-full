# 测试与性能说明

## 1. 自动回归（不需要数据库）

在项目根目录：

```bash
bash scripts/build.sh
bash scripts/test.sh
```

`SecSearch_regression` 检查 Base64 已知向量、UTF-8、SM4 边界长度往返、随机 IV、独立 Tag 轮换、校验失败不返回明文、4 线程/小队列批量解密顺序、回调异常后的复用、同实例并发调用、请求 ID 并发生成及销毁密钥排除。

这些检查用于功能正确性与回归，不构成密码强度证明或完整安全评审。没有显式启用数据库集成测试时，CTest 会显示 `integration (Skipped)`。

## 2. 数据库集成测试

只使用独立的、库名前缀为 **secsearch_test** 的测试库。测试会插入记录、故意损坏一条自己插入的记录的 Tag，并创建索引重建任务；成功后删除自己的记录和任务。进程被中断或部分失败时可能留有测试数据，所以不要用业务库。

由管理员为测试库建立表和专用账户。以下用 SQL 文件中的库名替换为 `secsearch_test`，不会对业务库执行清空操作：

```bash
sed 's/\bsecsearch\b/secsearch_test/g' create_table.sql | mysql -u root -p
```

再使用 MySQL 管理客户端给测试用户授予该库的访问权限。需要 SELECT、INSERT、UPDATE、DELETE；建表由管理员完成。

```bash
export SECSEARCH_HOST=127.0.0.1
export SECSEARCH_PORT=3306
export SECSEARCH_USER=secsearch
export SECSEARCH_DB=secsearch_test
read -rs -p 'Test database password: ' SECSEARCH_PASSWORD; echo
export SECSEARCH_PASSWORD
export SECSEARCH_RUN_INTEGRATION=YES
ctest --test-dir build -R integration --output-on-failure
unset SECSEARCH_PASSWORD SECSEARCH_RUN_INTEGRATION
```

覆盖内容：

| 类别 | 重点 |
|---|---|
| 精确查询 | 中文、多字符、单字符姓名 |
| 模糊查询 | 中文中缀、`1111` 等重复片段、单字符拒绝 |
| 完整性 | 查询字段以外的字段 Tag 失败也拒绝整行 |
| 独立轮换 | Tag/加密/索引依次轮换后读取新旧数据 |
| 重建 | 不同加密版本的数据按当前索引密钥重建 |
| 并发 | 8 个独立 DAO/QueryService 线程同时查询 |
| 连接池 | 耗尽等待、超时、归还唤醒、关闭唤醒、重新初始化、守卫晚于池析构 |
| 更新与删除 | 更新后新旧精确索引、删除与重复删除、不存在记录的更新 |

8 线程验证是功能检查，不是压力测试。吞吐量、长时间运行、断网恢复、多进程首次初始化/轮换仍需专门实验。

## 3. CLI 手工检查

1. 启动应用，插入 README 的两条虚构数据。
2. 精确查询姓名 `张三`，应返回对应完整记录；查询不存在姓名应返回空结果。
3. 模糊查询地址 `洪山区`，再查手机号 `1111`，均应正确命中。
4. 更新一条记录，确认旧关键词不命中，新关键词命中；删除后两类查询均不返回该记录。
5. 退出后重新启动，确认使用同一 KEK 能读取已写数据。
6. 在测试库分别轮换 Tag、加密和索引密钥，每次插入新记录并检查旧、新记录均可查询。
7. 索引密钥轮换后，先停止其他写入，再重建所需字段的索引，检查任务状态与查询结果。
8. 对已包含密钥的测试库使用另一份临时 KEK，启动应失败，原 key_config 不应被覆盖；随后恢复正确配置。

查看数据库存储，可由管理员执行：

```sql
SELECT id, enc_key_version, name_cipher, name_blind_idx, name_tag
FROM secsearch.sensitive_data LIMIT 5;
SELECT operation, candidate_count, result_count, duration_ms, status
FROM secsearch.audit_log ORDER BY id DESC LIMIT 10;
```

不要在展示或报告里暴露 KEK、工作密钥或真实个人信息。

## 4. 保留的原交互式测试

```bash
cmake -S . -B build -DSECSEARCH_BUILD_LEGACY_TESTS=ON
cmake --build build -j2
export SECSEARCH_DB=secsearch_test
export SECSEARCH_ALLOW_TEST_WRITES=YES
# 设置 SECSEARCH_HOST、SECSEARCH_PORT、SECSEARCH_USER、SECSEARCH_PASSWORD 后运行：
./build/bin/SecSearch_test
```

菜单包含功能、性能、边界稳定性、安全相关实验。原测试使用独立的固定测试密钥，不能用于验证已有业务数据。原测试部分预期与现在的 UTF-8 最小长度和实例限流存在差异，可能因测试顺序或样本分布出现失败；它们已保留为实验材料，不作为整理版自动验收入口。

## 5. 原有性能对比

```bash
cmake -S . -B build -DSECSEARCH_BUILD_BENCHMARKS=ON
cmake --build build -j2
./build/bin/SecSearch_SM4test
```

`SecSearch_SM4test` 不需要数据库，对比 OpenHiTLS 与 GmSSL 的 SM4 运算。依赖上传包自带 GmSSL 共享库。若系统加载器找不到 `libgmssl.so.3`，可在本次进程显式指定：

```bash
LD_LIBRARY_PATH="$PWD/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ./build/bin/SecSearch_SM4test
```

数据库性能对比先设置上节测试环境变量与 `SECSEARCH_ALLOW_TEST_WRITES=YES`：

```bash
./build/bin/SecSearch_PerfCompare
```

它测试串行 GmSSL 与 OpenHiTLS 并行解密 + HMAC 路径，选择 1 千、1 万或 10 万条数据。它对比的是两条具体实现路径，不能直接据此认定整个数据库查询系统在所有负载下提速相同比例。

推荐记录硬件/核心数、操作系统、编译器、Release 优化、库版本与参数、数据库位置、数据规模、连接池与工作线程数、冷热缓存、重复次数。查询压力测试至少报告成功率、错误率、QPS、P50/P95/P99 延迟，并将插入、检索、解密等阶段分别计时。带每实例 10 次/秒限流的 QueryService 不适合直接用来测无限制单实例 QPS。

整理版没有预填“提升百分比”。实际运行记录见 VALIDATION.md。
