// SPDX-License-Identifier: MIT
#include <xnuva/mining/engine.h>
#include <xnuva/mining/header80.h>
#include <openssl/evp.h>
#include <atomic>
#include <charconv>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <thread>
using namespace xnuva::mining;
using namespace std::chrono_literals;

unsigned digit(char c) {
    if (c >= '0' && c <= '9') return c-'0';
    if (c >= 'a' && c <= 'f') return c-'a'+10;
    if (c >= 'A' && c <= 'F') return c-'A'+10;
    throw std::invalid_argument("invalid hex");
}
template<class Bytes> Bytes decode(std::string_view s) {
    Bytes out{};
    if (s.size() != 2*out.size()) throw std::invalid_argument("wrong hex length");
    for (std::size_t i=0;i<out.size();++i) out[i]=digit(s[2*i])*16+digit(s[2*i+1]);
    return out;
}
std::uint64_t number(std::string_view s) {
    std::uint64_t value{};
    auto [p, ec]=std::from_chars(s.data(),s.data()+s.size(),value);
    if(ec!=std::errc{} || p!=s.data()+s.size()) throw std::invalid_argument("invalid number");
    return value;
}
Uint256LE scrypt(const Header80& header) {
    Uint256LE out{};
    if (EVP_PBE_scrypt(reinterpret_cast<const char*>(header.data()),header.size(),
                       header.data(),header.size(),1024,1,1,32*1024*1024,
                       out.data(),out.size()) != 1)
        throw std::runtime_error("Scrypt failed");
    return out;
}
struct Job final : Adapter {
    Header80 header; Uint256LE target;
    std::uint64_t begin{}, end{};
    std::atomic<std::uint64_t> found{std::uint64_t{1}<<32};
    std::shared_ptr<const Work> acquire(std::optional<std::string> exhausted,std::stop_token) override {
        if(exhausted) return {};
        auto w=std::make_shared<Work>();
        w->id="finite-batch"; w->algorithm="Scrypt"; w->nonce_begin=begin; w->nonce_end=end;
        return w;
    }
    bool hash(const Work&,std::uint32_t nonce,unsigned,std::stop_token) override {
        return MeetsTarget(scrypt(WithNonce(header,nonce)),target);
    }
    Submission submit(const Work&,std::uint32_t nonce,std::stop_token) override {
        if(!MeetsTarget(scrypt(WithNonce(header,nonce)),target)) return Submission::rejected;
        found.store(nonce);
        return Submission::accepted; // local result only; no network submission
    }
};
int main(int argc,char** argv) {
    try {
        if(argc==2 && std::string_view(argv[1])=="--selftest") {
            if(scrypt(Header80{})!=decode<Uint256LE>("161d0876f3b93b1048cda1bdeaa7332ee210f7131b42013cb43913a6553a4b69"))
                throw std::runtime_error("Scrypt vector mismatch");
            return 0;
        }
        if(argc!=6) throw std::invalid_argument("usage: xnuva-pow-worker HEADER_HEX TARGET_LE_HEX BEGIN END THREADS");
        auto job=std::make_shared<Job>();
        job->header=decode<Header80>(argv[1]); job->target=decode<Uint256LE>(argv[2]);
        job->begin=number(argv[3]); job->end=number(argv[4]);
        auto threads=number(argv[5]);
        if(threads<1 || threads>256 || job->begin>=job->end || job->end>(std::uint64_t{1}<<32) ||
           job->end-job->begin>65536) throw std::invalid_argument("invalid bounded search");
        Engine engine;
        engine.start(job,{static_cast<unsigned>(threads),64,5ms});
        auto deadline=std::chrono::steady_clock::now()+60s;
        while(std::chrono::steady_clock::now()<deadline) {
            auto status=engine.status();
            if(status.state==State::faulted) throw std::runtime_error("worker failure");
            if(status.state==State::waiting) {
                engine.stop();
                status=engine.status();
                std::cout<<"{\"hashes\":"<<status.hashes<<",\"nonce\":";
                auto nonce=job->found.load();
                if(nonce==(std::uint64_t{1}<<32)) std::cout<<"null"; else std::cout<<nonce;
                std::cout<<"}\n";
                return 0;
            }
            std::this_thread::sleep_for(5ms);
        }
        engine.stop();
        throw std::runtime_error("worker deadline exceeded");
    } catch(const std::exception& e) { std::cerr<<e.what()<<"\n"; return 1; }
}
