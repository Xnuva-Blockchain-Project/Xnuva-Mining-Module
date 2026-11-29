// SPDX-License-Identifier: MIT
#include <xnuva/mining/engine.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <exception>
#include <stdexcept>
#include <unordered_map>
#include <vector>

namespace xnuva::mining {
namespace {
constexpr auto NONCE_LIMIT = std::uint64_t{1} << 32;
void delay(std::stop_token stop, std::chrono::milliseconds interval)
{
    std::mutex mutex;
    std::condition_variable_any cv;
    std::unique_lock lock(mutex);
    cv.wait_for(lock, stop, interval, [] { return false; });
}
}
Engine::~Engine() { stop(); }

void Engine::start(std::shared_ptr<Adapter> adapter, Options options)
{
    if (!adapter || options.threads == 0 || options.threads > 256 ||
        options.hashes_per_worker == 0 || options.hashes_per_worker > 4096 ||
        options.retry_delay.count() < 1 || options.retry_delay.count() > 60000)
        throw std::invalid_argument("invalid mining options");
    std::lock_guard lifecycle(lifecycle_mutex_);
    if (thread_.joinable()) throw std::logic_error("stop previous mining session first");
    {
        std::lock_guard lock(status_mutex_);
        status_ = {};
        status_.state = State::starting;
        started_ = std::chrono::steady_clock::now();
    }
    try {
        thread_ = std::jthread([this, adapter = std::move(adapter), options](std::stop_token stop) {
            run(stop, adapter, options);
        });
    } catch (...) {
        std::lock_guard lock(status_mutex_);
        status_.state = State::faulted;
        status_.error = "unable to create coordinator";
        throw;
    }
}
void Engine::stop()
{
    std::lock_guard lifecycle(lifecycle_mutex_);
    if (thread_.joinable()) {
        thread_.request_stop();
        thread_.join();
    }
    std::lock_guard lock(status_mutex_);
    if (status_.state != State::faulted) status_.state = State::stopped;
}
Status Engine::status() const
{
    std::lock_guard lock(status_mutex_);
    return status_;
}
void Engine::run(std::stop_token stop, std::shared_ptr<Adapter> adapter, Options options) noexcept
{
    try {
        // Retain search cursor for every work id within this bounded session.
        // Fail closed instead of silently repeating nonces if an adapter floods ids.
        struct Cursor { std::uint64_t next, begin, end; std::string algorithm; };
        std::unordered_map<std::string, Cursor> cursors;
        std::optional<std::string> exhausted;
        while (!stop.stop_requested()) {
            auto work = adapter->acquire(exhausted, stop);
            if (stop.stop_requested()) break;
            if (!work) {
                { std::lock_guard lock(status_mutex_);
                  status_.state = State::waiting; status_.hashes_per_second = 0; }
                delay(stop, options.retry_delay);
                continue;
            }
            if (work->id.empty() || work->algorithm.empty() ||
                work->nonce_begin >= work->nonce_end || work->nonce_end > NONCE_LIMIT)
                throw std::runtime_error("adapter supplied invalid work");
            if (!cursors.contains(work->id) && cursors.size() >= 65536)
                throw std::runtime_error("work history limit; restart session");
            auto [it, inserted] = cursors.try_emplace(work->id, Cursor{
                work->nonce_begin, work->nonce_begin, work->nonce_end, work->algorithm});
            auto& cursor = it->second;
            if (!inserted && (cursor.begin != work->nonce_begin || cursor.end != work->nonce_end ||
                              cursor.algorithm != work->algorithm))
                throw std::runtime_error("adapter reused id for different work metadata");
            if (cursor.next == cursor.end) {
                exhausted = work->id;
                delay(stop, options.retry_delay);
                continue;
            }
            exhausted.reset();
            auto first = cursor.next;
            auto last = std::min(cursor.end, first + std::uint64_t(options.threads) * options.hashes_per_worker);
            std::atomic<std::uint64_t> count{0}, candidates{0}, winner{NONCE_LIMIT};
            std::atomic<bool> failed{false};
            {
                std::lock_guard lock(status_mutex_);
                status_.state = State::hashing;
                status_.algorithm = work->algorithm;
            }
            // Workers share only immutable work. Use 64-bit counters so nonce
            // 0xffffffff is tested once without wrapping to zero.
            {
                std::vector<std::jthread> workers;
                workers.reserve(options.threads);
                for (unsigned i = 0; i < options.threads; ++i) {
                    workers.emplace_back([&, i] {
                        try {
                            for (auto n = first + i; n < last && !stop.stop_requested() &&
                                 !failed.load(); n += options.threads) {
                                const bool hit = adapter->hash(*work, static_cast<std::uint32_t>(n), i, stop);
                                ++count;
                                if (hit) {
                                    ++candidates;
                                    auto unset = NONCE_LIMIT;
                                    winner.compare_exchange_strong(unset, n);
                                }
                            }
                        } catch (...) { failed.store(true); }
                    });
                }
            } // join every worker before touching template or adapter submission
            cursor.next = last;
            const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started_).count();
            {
                std::lock_guard lock(status_mutex_);
                status_.hashes += count.load();
                status_.candidates += candidates.load();
                status_.hashes_per_second = elapsed > 0 ? status_.hashes / elapsed : 0;
            }
            if (failed.load()) throw std::runtime_error("hash worker failed");
            if (stop.stop_requested()) break;
            if (winner.load() != NONCE_LIMIT) {
                const auto result = adapter->submit(*work, static_cast<std::uint32_t>(winner.load()), stop);
                std::lock_guard lock(status_mutex_);
                switch (result) {
                    case Submission::accepted: ++status_.accepted; cursor.next = cursor.end; break;
                    case Submission::stale: ++status_.stale; cursor.next = cursor.end; break;
                    case Submission::rejected: ++status_.rejected; cursor.next = cursor.end; break;
                }
            }
            if (cursor.next == cursor.end) exhausted = work->id;
        }
        std::lock_guard lock(status_mutex_);
        status_.state = State::stopped;
        status_.hashes_per_second = 0;
    } catch (...) {
        std::lock_guard lock(status_mutex_);
        status_.state = State::faulted;
        status_.hashes_per_second = 0;
        status_.error = "mining adapter or worker failure";
    }
}
} // namespace xnuva::mining
