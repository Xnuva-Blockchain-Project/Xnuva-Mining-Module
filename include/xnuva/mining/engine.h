// SPDX-License-Identifier: MIT
#pragma once
#include <chrono>
#include <atomic>
#include <deque>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>

namespace xnuva::mining {
enum class State { stopped, starting, waiting, hashing, faulted };
enum class Submission { accepted, stale, rejected };

// Opaque immutable chain-owned template. A new id MUST identify a new nonce
// search space (including extra nonce/coinbase changes), never merely a refresh.
struct Work {
    virtual ~Work() = default;
    std::string id;
    std::string algorithm;
    std::uint64_t nonce_begin{0};
    std::uint64_t nonce_end{std::uint64_t{1} << 32}; // exclusive
};

class Adapter {
public:
    virtual ~Adapter() = default;
    // Serialized on coordinator. Null means no eligible work. If exhausted_id
    // is supplied, return a different work id or null. Recheck sync, peers,
    // chain identity, activation, reward destination and template validity.
    virtual std::shared_ptr<const Work> acquire(std::optional<std::string> exhausted_id,
                                                std::stop_token stop) = 0;
    // Concurrent calls with distinct worker indices. True means candidate meets
    // the chain-owned target. All operations must honor cancellation promptly.
    virtual bool hash(const Work&, std::uint32_t nonce, unsigned worker,
                      std::stop_token stop) = 0;
    // Serialized. MUST independently revalidate work/nonce and atomically
    // enforce current chain policy before submission; stale is normal.
    virtual Submission submit(const Work&, std::uint32_t nonce, std::stop_token stop) = 0;
};

struct Options {
    unsigned threads{1};
    unsigned hashes_per_worker{64};
    std::chrono::milliseconds retry_delay{250};
};
struct Status {
    State state{State::stopped};
    std::string algorithm;
    std::uint64_t hashes{0}, candidates{0}, accepted{0}, stale{0}, rejected{0};
    // Approximate rolling five-second rate; zero outside active hashing.
    double hashes_per_second{0};
    double session_hashes_per_second{0};
    std::string error;
};

// Explicit opt-in only. No daemon, wallet, RPC or private key access.
class Engine {
public:
    Engine() = default;
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    void start(std::shared_ptr<Adapter>, Options = {});
    void stop();
    Status status() const;
private:
    void run(std::stop_token, std::shared_ptr<Adapter>, Options) noexcept;
    mutable std::mutex status_mutex_;
    std::mutex lifecycle_mutex_;
    Status status_;
    std::atomic<std::uint64_t> completed_hashes_{0};
    using Clock = std::chrono::steady_clock;
    struct Sample { Clock::time_point time; std::uint64_t hashes; };
    mutable std::deque<Sample> samples_;
    void sample_locked(Clock::time_point now, std::uint64_t hashes) const;
    Clock::time_point started_{};
    Clock::time_point ended_{};
    std::jthread thread_;
};
} // namespace xnuva::mining
