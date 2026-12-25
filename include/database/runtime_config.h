#pragma once
#include <cstdlib>
#include <stdexcept>
#include <string>
namespace database {
inline std::string envOr(const char* name, const char* fallback) {
    const char* value = std::getenv(name);
    return value ? value : fallback;
}
inline unsigned int portFromEnv() {
    std::string value = envOr("SECSEARCH_PORT", "3306");
    size_t end = 0;
    int port = std::stoi(value, &end);
    if (end != value.size() || port < 1 || port > 65535)
        throw std::invalid_argument("SECSEARCH_PORT must be 1..65535");
    return static_cast<unsigned int>(port);
}
} // namespace database
