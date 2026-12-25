# 第三方依赖说明

以下密码库二进制与头文件均来自用户上传包，本次不修改其实现，也没有重新生成或下载密码库。本次整理不为这些二进制宣称未知的源代码版本、构建选项、支持架构或合规认证。

| 目录/文件 | 默认使用情况 |
|---|---|
| `include/hitls/`、`lib/libhitls_crypto.a`、`lib/libhitls_bsl.a` | 默认使用；Linux x86_64 自带构建 |
| `include/gmssl/`、`lib/libgmssl.so.3.3` | 可选性能对比；`libgmssl.so`、`.so.3` 提供同一库内容 |
| `third_party/mysql/mysql/`、`third_party/mysql/libmysqlclient.a` | 仅 SECSEARCH_USE_BUNDLED_MYSQL=ON 时使用 |
| 系统 MySQL client、OpenSSL、zlib、zstd、Threads | 由 CMake 查找；默认依赖系统 MySQL 客户端开发包 |

原包的 MySQL 头文件版本、GmSSL 头文件版本可从它们自己的 version 头文件核对；这些信息不能代替每个静态库的完整来源证明。二进制 SHA-256 记录在本文件夹的 BINARY_SHA256SUMS.txt，只用于交付内容核对。

本项目没有附带完整的第三方源码及独立许可证集合。头文件中的原始版权与许可声明保持原样。若要公开发布或对外分发，应由项目维护者确认来源、匹配的许可证、必要的告知和源代码提供义务；不要把项目 README 的学习用途声明当作第三方许可证。

建议后续维护时固定各依赖的正式发行版本和构建参数，从可信来源重新构建并保存许可证。ARM64 等其他架构必须替换当前自带的 Linux x86_64 库，不能仅修改 CMake 架构参数。
