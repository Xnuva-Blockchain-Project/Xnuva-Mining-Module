// SPDX-License-Identifier: MIT
// Bounded local proof worker; never owns chain policy or RPC credentials.
#include <xnuva/mining/engine.h>
#include <xnuva/mining/header80.h>
#include <xnuva_randomx/engine.h>
#include <openssl/evp.h>
#include <atomic>
#include <charconv>
#include <chrono>
#include <iostream>
#include <memory>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
using namespace xnuva::mining;
using namespace std::chrono_literals;
using xnuva::randomx_foundation::FullHasher;
using xnuva::randomx_foundation::LightHasher;
constexpr std::uint64_t LIMIT = std::uint64_t{1} << 32;

unsigned digit(char c) {
    if(c>='0' && c<='9') return c-'0';
    if(c>='a' && c<='f') return c-'a'+10;
    if(c>='A' && c<='F') return c-'A'+10;
    throw std::invalid_argument("invalid hex");
}
template<class B> B decode(const std::string& s) {
    B b{};
    if(s.size()!=2*b.size()) throw std::invalid_argument("invalid hex length");
    for(std::size_t i=0;i<b.size();++i) b[i]=digit(s[2*i])*16+digit(s[2*i+1]);
    return b;
}
std::uint64_t number(const std::string& s) {
    std::uint64_t v{};
    auto [p,e]=std::from_chars(s.data(),s.data()+s.size(),v);
    if(e!=std::errc{} || p!=s.data()+s.size()) throw std::invalid_argument("invalid integer");
    return v;
}
Uint256LE scrypt(const Header80& h) {
    Uint256LE out{};
    if(EVP_PBE_scrypt(reinterpret_cast<const char*>(h.data()),h.size(),h.data(),
        h.size(),1024,1,1,32*1024*1024,out.data(),out.size())!=1)
        throw std::runtime_error("Scrypt failed");
    return out;
}
struct Job final: Adapter {
    Header80 header{};
    Uint256LE target{};
    std::uint64_t begin{},end{};
    FullHasher* full{};
    LightHasher* light{};
    std::atomic<std::uint64_t> winner{LIMIT};
    std::shared_ptr<const Work> acquire(std::optional<std::string> exhausted,std::stop_token) override {
        if(exhausted) return {};
        auto w=std::make_shared<Work>();
        w->id="bounded-template"; w->algorithm=full?"RandomX V2":"Scrypt";
        w->nonce_begin=begin; w->nonce_end=end;
        return w;
    }
    bool hash(const Work&,std::uint32_t n,unsigned i,std::stop_token) override {
        const auto h=WithNonce(header,n);
        return MeetsTarget(full?full->Hash80ByteHeaderForWorker(i,std::as_bytes(std::span{h})):scrypt(h),target);
    }
    Submission submit(const Work&,std::uint32_t n,std::stop_token) override {
        const auto h=WithNonce(header,n);
        if(!MeetsTarget(light?light->Hash80ByteHeader(std::as_bytes(std::span{h})):scrypt(h),target))
            throw std::runtime_error("independent local proof check failed");
        winner.store(n);
        return Submission::accepted; // local only
    }
};
int main(int argc,char** argv) {
    try {
        if(argc!=2) throw std::invalid_argument("usage: xnuva-randomx-worker THREADS");
        const auto threads=number(argv[1]);
        if(threads<1 || threads>256) throw std::invalid_argument("invalid thread count");
        std::string previous;
        std::unique_ptr<FullHasher> full;
        std::unique_ptr<LightHasher> light;
        std::string line;
        while(std::getline(std::cin,line)) {
            if(line=="quit") return 0;
            if(line.size()>512) throw std::invalid_argument("oversized job");
            std::istringstream input(line);
            std::string seed,header,target,begin,end,extra;
            if(!(input>>seed>>header>>target>>begin>>end) || input>>extra)
                throw std::invalid_argument("invalid job");
            auto job=std::make_shared<Job>();
            job->header=decode<Header80>(header); job->target=decode<Uint256LE>(target);
            job->begin=number(begin); job->end=number(end);
            if(job->begin>=job->end || job->end>LIMIT || job->end-job->begin>65536)
                throw std::invalid_argument("invalid bounded search");
            if(seed!=previous) {
                full.reset(); light.reset();
                if(seed!="-") {
                    auto key=decode<Uint256LE>(seed);
                    full=std::make_unique<FullHasher>(std::as_bytes(std::span{key}),threads);
                    light=std::make_unique<LightHasher>(std::as_bytes(std::span{key}));
                }
                previous=seed;
            }
            job->full=full.get(); job->light=light.get();
            Engine engine;
            engine.start(job,{static_cast<unsigned>(threads),32,5ms});
            auto deadline=std::chrono::steady_clock::now()+120s;
            for(;;) {
                auto status=engine.status();
                if(status.state==State::faulted) throw std::runtime_error("proof worker failed");
                if(status.state==State::waiting) {
                    engine.stop();
                    status=engine.status();
                    std::cout<<"{\"hashes\":"<<status.hashes<<",\"nonce\":";
                    if(job->winner.load()==LIMIT) std::cout<<"null";
                    else std::cout<<job->winner.load();
                    std::cout<<"}\n"<<std::flush;
                    break;
                }
                if(std::chrono::steady_clock::now()>=deadline) throw std::runtime_error("job deadline");
                std::this_thread::sleep_for(5ms);
            }
        }
        return 0;
    } catch(const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; }
}
