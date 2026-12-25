#pragma once
#include <mysql/mysql.h>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>

namespace database {
struct PoolState;
// A checked-out connection is confined to its borrowing thread.
class ConnectionGuard {
public:
    ConnectionGuard(MYSQL* conn, std::shared_ptr<PoolState> state);
    ~ConnectionGuard();
    MYSQL* get() const { return conn_; }
    ConnectionGuard(const ConnectionGuard&) = delete;
    ConnectionGuard& operator=(const ConnectionGuard&) = delete;
private:
    friend class ConnectionPool;
    MYSQL* conn_;
    std::shared_ptr<PoolState> state_;
};
class ConnectionPool {
public:
    ConnectionPool();
    void init(const std::string& host, const std::string& user,
              const std::string& passwd, const std::string& db,
              unsigned int port = 3306, size_t poolSize = 10);
    std::unique_ptr<ConnectionGuard> getConnection(
        std::chrono::milliseconds timeout = std::chrono::seconds(5));
    void closeAll();
    ~ConnectionPool();
private:
    std::string host_, user_, passwd_, db_;
    unsigned int port_ = 3306;
    std::shared_ptr<PoolState> state_;
    MYSQL* createConnection();
};
ConnectionPool& getGlobalConnectionPool();
} // namespace database
