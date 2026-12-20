#include "server.hpp"

#include <array>
#include <cerrno>
#include <iostream>
#include <string>
#include <string_view>

#include <sys/socket.h>

#include "command.hpp"

namespace auth
{
namespace server
{
Server::Server(std::string_view adminUsername, std::string_view adminPassword,
    const int port, const std::atomic<bool>& running)
    : running_(running),
      store_(adminUsername, adminPassword),
      socket_(port),
      session_{}
{
    std::cout << "Add administrator user '" << adminUsername << "/***'\n";
    std::cout << "Listening on port " << port << '\n';
}

void Server::Run()
{
    while (running_.load(std::memory_order_relaxed))
    {
        ProcessIncome();
    }
}

void Server::Stop()
{
    shutdown(socket_.Handler(), SHUT_RDWR);
}

void Server::ProcessIncome()
{
    std::array<char, 4096> buffer{};
    sockaddr_storage peerAddr{};
    socklen_t peerLen = sizeof(peerAddr);

    const ssize_t received = recvfrom(socket_.Handler(), buffer.data(),
        buffer.size() - 1, 0, reinterpret_cast<sockaddr*>(&peerAddr),
        &peerLen);
    if (received < 0)
    {
        if (errno == EINTR || !running_.load(std::memory_order_relaxed))
        {
            return;
        }
        std::cerr << "recvfrom failed\n";
        return;
    }

    std::string_view raw{buffer.data(), static_cast<std::size_t>(received)};
    while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r'))
    {
        raw.remove_suffix(1);
    }

    std::string response{};
    try
    {
        const Command cmd{raw};
        response = core::ExecuteCommand(store_, cmd);
    }
    catch (const std::exception& err)
    {
        response = std::string{"error: "} + err.what() + "\n";
    }

    sendto(socket_.Handler(), response.data(), response.size(), 0,
        reinterpret_cast<const sockaddr*>(&peerAddr), peerLen);
}
} // namespace server
} // namespace auth