// SPDX-License-Identifier: MIT
#include <xnuva/mining/engine.h>
#include <xnuva/mining/header80.h>
#include <chrono>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
using namespace xnuva::mining;
using namespace std::chrono_literals;
void require(bool condition) { if (!condition) throw std::runtime_error("mining test failed"); }
struct Fake final : Adapter {
    std::mutex mutex;
    std::set<std::uint32_t> seen;
    bool fault{false};
    bool hit{false};
    Submission result{Submission::accepted};
    std::shared_ptr<const Work> acquire(std::optional<std::string> exhausted, std::stop_token) override {
        if (exhausted) return {};
        auto w = std::make_shared<Work>();
        w->id = "fixture"; w->algorithm = "synthetic";
        w->nonce_begin = (std::uint64_t{1} << 32) - 17;
        return w;
    }
    bool hash(const Work&, std::uint32_t nonce, unsigned, std::stop_token) override {
        std::lock_guard lock(mutex);
        if (fault) throw std::runtime_error("fixture fault");
        require(seen.insert(nonce).second);
        return hit && nonce == 0xffffffffU;
    }
    Submission submit(const Work&, std::uint32_t nonce, std::stop_token) override {
        require(nonce == 0xffffffffU);
        return result;
    }
};
template<class Predicate> void wait_for(Predicate ready) {
    auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!ready() && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(1ms);
    require(ready());
}
struct Slow final : Adapter {
    std::atomic<unsigned> submitted{0};
    bool early_hit{false};
    std::shared_ptr<const Work> acquire(std::optional<std::string> exhausted,std::stop_token) override {
        if (exhausted) return {};
        auto w=std::make_shared<Work>();
        w->id="slow"; w->algorithm="synthetic";
        return w;
    }
    bool hash(const Work&,std::uint32_t nonce,unsigned,std::stop_token) override {
        std::this_thread::sleep_for(5ms);
        return early_hit && nonce==0;
    }
    Submission submit(const Work&,std::uint32_t nonce,std::stop_token) override {
        require(nonce==0); ++submitted; return Submission::accepted;
    }
};
int main() {
    Header80 original{};
    original[75] = 0xab;
    auto header = WithNonce(original, 0x12345678U);
    require(header[75] == 0xab && header[76] == 0x78 && header[77] == 0x56 &&
            header[78] == 0x34 && header[79] == 0x12 && original[76] == 0);
    Uint256LE hash{}, target{};
    target[31] = 1; hash[0] = 255;
    require(MeetsTarget(hash, target));
    hash[31] = 2;
    require(!MeetsTarget(hash, target));
    require(MeetsTarget(target, target));
    Engine engine;
    require(engine.status().state == State::stopped);
    for (auto result : {Submission::accepted, Submission::stale, Submission::rejected}) {
        auto adapter = std::make_shared<Fake>();
        adapter->hit = true; adapter->result = result;
        engine.start(adapter, {1, 2, 5ms});
        wait_for([&] { return engine.status().state == State::waiting; });
        engine.stop();
        auto status = engine.status();
        require(status.hashes == 17 && status.candidates == 1 && adapter->seen.size() == 17);
        require(status.accepted == (result == Submission::accepted));
        require(status.stale == (result == Submission::stale));
        require(status.rejected == (result == Submission::rejected));
        require(status.state == State::stopped);
    }
    auto adapter = std::make_shared<Fake>();
    engine.start(adapter, {4, 2, 5ms});
    wait_for([&] { return engine.status().state == State::waiting; });
    engine.stop();
    require(engine.status().hashes == 17 && engine.status().accepted == 0);
    adapter = std::make_shared<Fake>(); adapter->fault = true;
    engine.start(adapter, {2, 2, 5ms});
    wait_for([&] { return engine.status().state == State::faulted; });
    engine.stop();
    require(engine.status().state == State::faulted);

    auto slow=std::make_shared<Slow>();
    engine.start(slow,{4,4096,5ms});
    wait_for([&]{ return engine.status().hashes>=16; });
    std::this_thread::sleep_for(350ms);
    auto live=engine.status();
    require(live.state==State::hashing && live.hashes>16 && live.hashes_per_second>0);
    const auto stop_start=std::chrono::steady_clock::now();
    engine.stop();
    require(std::chrono::steady_clock::now()-stop_start<1s);
    auto stopped=engine.status();
    require(stopped.hashes>=live.hashes && stopped.hashes_per_second==0 && stopped.session_hashes_per_second>0);
    std::this_thread::sleep_for(100ms);
    require(engine.status().session_hashes_per_second==stopped.session_hashes_per_second);

    slow=std::make_shared<Slow>(); slow->early_hit=true;
    engine.start(slow,{4,4096,5ms});
    wait_for([&]{ return engine.status().accepted==1; });
    engine.stop();
    require(slow->submitted==1 && engine.status().hashes<100);
}
