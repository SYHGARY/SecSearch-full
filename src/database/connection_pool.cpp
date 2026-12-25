#include "database/connection_pool.h"
#include <condition_variable>
#include <stdexcept>
#include <vector>

namespace database {
struct PoolState {
    std::mutex mutex;
    std::condition_variable available;
    std::vector<MYSQL*> idle;
    size_t borrowed = 0;
    bool initialized = false;
    bool closing = false;
};
namespace {
void initMysqlThread() {
    // Library initialization is process-wide. Do not end it while another pool
    // or a checked-out connection may still use the client library.
    static std::once_flag once;
    std::call_once(once, [] {
        if (mysql_library_init(0, nullptr, nullptr) != 0)
            throw std::runtime_error("MySQL client initialization failed");
    });
    struct ThreadContext {
        ThreadContext() {
            if (mysql_thread_init() != 0) throw std::runtime_error("MySQL thread initialization failed");
        }
        ~ThreadContext() { mysql_thread_end(); }
    };
    thread_local ThreadContext context;
    (void)context;
}
}
ConnectionGuard::ConnectionGuard(MYSQL* conn, std::shared_ptr<PoolState> state)
    : conn_(conn), state_(std::move(state)) {}
ConnectionGuard::~ConnectionGuard() {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->closing) {
        if (conn_) mysql_close(conn_);
    } else {
        // nullptr preserves a slot after failed reconnect; the next borrower retries.
        state_->idle.push_back(conn_);
    }
    --state_->borrowed;
    state_->available.notify_one();
}
ConnectionPool::ConnectionPool() : state_(std::make_shared<PoolState>()) {}
void ConnectionPool::init(const std::string& host, const std::string& user,
                          const std::string& passwd, const std::string& db,
                          unsigned int port, size_t poolSize) {
    if (!poolSize) throw std::invalid_argument("Pool size must be positive");
    initMysqlThread();
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->initialized) return;
    if (state_->borrowed) throw std::runtime_error("Connections are still checked out");
    host_ = host; user_ = user; passwd_ = passwd; db_ = db; port_ = port;
    state_->idle.reserve(poolSize);
    try {
        for (size_t i = 0; i < poolSize; ++i) state_->idle.push_back(createConnection());
    } catch (...) {
        for (MYSQL* conn : state_->idle) if (conn) mysql_close(conn);
        state_->idle.clear();
        throw;
    }
    state_->closing = false;
    state_->initialized = true;
}
MYSQL* ConnectionPool::createConnection() {
    MYSQL* conn = mysql_init(nullptr);
    if (!conn) throw std::runtime_error("mysql_init failed");
    unsigned int timeout = 5;
    mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
    mysql_options(conn, MYSQL_OPT_READ_TIMEOUT, &timeout);
    mysql_options(conn, MYSQL_OPT_WRITE_TIMEOUT, &timeout);
    mysql_options(conn, MYSQL_SET_CHARSET_NAME, "utf8mb4");
    // Automatic reconnect is disabled: it would silently discard transactions.
    if (!mysql_real_connect(conn, host_.c_str(), user_.c_str(), passwd_.c_str(),
                            db_.c_str(), port_, nullptr, 0)) {
        std::string error = mysql_error(conn);
        mysql_close(conn);
        throw std::runtime_error("MySQL connect failed: " + error);
    }
    return conn;
}
std::unique_ptr<ConnectionGuard> ConnectionPool::getConnection(std::chrono::milliseconds timeout) {
    initMysqlThread();
    std::unique_lock<std::mutex> lock(state_->mutex);
    if (!state_->initialized || state_->closing) throw std::runtime_error("Connection pool is closed");
    if (!state_->available.wait_for(lock, timeout, [this] {
            return state_->closing || !state_->idle.empty();
        })) throw std::runtime_error("Timed out waiting for a MySQL connection");
    if (state_->closing) throw std::runtime_error("Connection pool is closed");
    // Allocate before removing the slot so allocation failure cannot leak it.
    auto guard = std::make_unique<ConnectionGuard>(nullptr, state_);
    MYSQL* conn = state_->idle.back();
    state_->idle.pop_back();
    ++state_->borrowed;
    lock.unlock();
    // A ping can block; it must not serialize other borrowers under the pool lock.
    try {
        if (conn && mysql_ping(conn) != 0) { mysql_close(conn); conn = nullptr; }
        if (!conn) conn = createConnection();
    } catch (...) {
        // guard returns the empty slot during stack unwinding.
        throw;
    }
    guard->conn_ = conn;
    return guard;
}
void ConnectionPool::closeAll() {
    std::lock_guard<std::mutex> lock(state_->mutex);
    state_->closing = true;
    state_->initialized = false;
    for (MYSQL* conn : state_->idle) if (conn) mysql_close(conn);
    state_->idle.clear();
    state_->available.notify_all();
    // Borrowed connections close on return, including after pool destruction.
}
ConnectionPool::~ConnectionPool() { closeAll(); }
ConnectionPool& getGlobalConnectionPool() { static ConnectionPool pool; return pool; }
} // namespace database
