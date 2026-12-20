#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "command.hpp"

namespace auth
{
namespace core
{
using SessionId = std::uint64_t;

class AuthStore
{
public:
    AuthStore(std::string_view adminUsername, std::string_view adminPassword);

    std::optional<SessionId> Login(std::string_view username, std::string_view password);
    bool Logout(SessionId sessionId);
    bool AddUser(SessionId sessionId, std::string_view username, std::string_view password);
    bool DelUser(SessionId sessionId, std::string_view username);

private:
    bool IsAdminSession(SessionId sessionId) const noexcept;

    std::string adminUsername_;
    std::unordered_map<std::string, std::string> users_;
    std::unordered_map<SessionId, std::string> sessions_;
    SessionId nextSessionId_ = 1;
};

std::string ExecuteCommand(AuthStore& store, const server::Command& command);
} // namespace core
} // namespace auth