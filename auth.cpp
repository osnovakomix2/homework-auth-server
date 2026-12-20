#include "auth.hpp"

#include <charconv>
#include <string>
#include <string_view>
#include <system_error>
#include <variant>

namespace auth
{
namespace core
{

namespace
{
std::optional<SessionId> ParseSessionId(std::string_view text) noexcept
{
    SessionId id = 0;
    const auto* const begin = text.data();
    const auto* const end = begin + text.size();
    const auto result = std::from_chars(begin, end, id);
    if (result.ec != std::errc{} || result.ptr != end || id == 0)
    {
        return std::nullopt;
    }
    return id;
}

template <class... Ts>
struct Overloaded : Ts...
{
    using Ts::operator()...;
};

template <class... Ts>
Overloaded(Ts...) -> Overloaded<Ts...>;

} // namespace

AuthStore::AuthStore(std::string_view adminUsername, std::string_view adminPassword)
    : adminUsername_(adminUsername)
{
    users_.emplace(std::string{adminUsername}, std::string{adminPassword});
}

std::optional<SessionId> AuthStore::Login(std::string_view username, std::string_view password)
{
    const auto it = users_.find(std::string{username});
    if (it == users_.end() || it->second != password)
    {
        return std::nullopt;
    }

    const SessionId sessionId = nextSessionId_++;
    sessions_.emplace(sessionId, it->first);
    return sessionId;
}

bool AuthStore::Logout(SessionId sessionId)
{
    return sessions_.erase(sessionId) > 0;
}

bool AuthStore::IsAdminSession(SessionId sessionId) const noexcept
{
    const auto it = sessions_.find(sessionId);
    if (it == sessions_.end())
    {
        return false;
    }
    return it->second == adminUsername_;
}

bool AuthStore::AddUser(SessionId sessionId, std::string_view username,
    std::string_view password)
{
    if (!IsAdminSession(sessionId))
    {
        return false;
    }
    if (username.empty() || password.empty())
    {
        return false;
    }
    return users_.emplace(std::string{username}, std::string{password}).second;
}

bool AuthStore::DelUser(SessionId sessionId, std::string_view username)
{
    if (!IsAdminSession(sessionId))
    {
        return false;
    }
    if (username == adminUsername_)
    {
        return false;
    }
    return users_.erase(std::string{username}) > 0;
}

std::string ExecuteCommand(AuthStore& store, const server::Command& command)
{
    return std::visit(
        Overloaded{
            [&](const server::args::Login& args) -> std::string
            {
                const auto sessionId = store.Login(args.username, args.password);
                if (!sessionId.has_value())
                {
                    return "error: invalid credentials\n";
                }
                return std::to_string(*sessionId) + "\n";
            },
            [&](const server::args::Logout& args) -> std::string
            {
                const auto sessionId = ParseSessionId(args.sessionId);
                if (!sessionId.has_value() || !store.Logout(*sessionId))
                {
                    return "error: invalid session\n";
                }
                return "ok\n";
            },
            [&](const server::args::Adduser& args) -> std::string
            {
                const auto sessionId = ParseSessionId(args.sessionId);
                if (!sessionId.has_value())
                {
                    return "error: invalid session\n";
                }
                if (!store.AddUser(*sessionId, args.username, args.password))
                {
                    return "error: permission denied or user exists\n";
                }
                return "ok\n";
            },
            [&](const server::args::Deluser& args) -> std::string
            {
                const auto sessionId = ParseSessionId(args.sessionId);
                if (!sessionId.has_value())
                {
                    return "error: invalid session\n";
                }
                if (!store.DelUser(*sessionId, args.username))
                {
                    return "error: permission denied or user not found\n";
                }
                return "ok\n";
            },
        },
        command.GetArgs());
}
} // namespace core
} // namespace auth