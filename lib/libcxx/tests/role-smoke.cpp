// role-smoke: what a C++ program gets in the `compositor` role of srv-init
// (DISPLAY.md §11): threads, exceptions, files of the root volume, a heap of
// a desktop's size, the master door of srv-display and the owner door of seat0.
#include <nomad/nm.h>
#include <nomad/proto/display.h>
#include <nomad/proto/input.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

template <class... Args> void say(const char *format, Args... args) {
    char line[120];
    std::snprintf(line, sizeof line, format, args...);
    nm_log(line);
}

constexpr std::uint64_t kRing = 0x5A0000000000;

} // namespace

int main() {
    std::atomic<int> sum{0};
    {
        std::vector<std::jthread> threads;
        for (int i = 1; i <= 4; i++)
            threads.emplace_back([&sum, i] { sum += i; });
    }
    say("role-smoke: threads %d", sum.load());

    try {
        throw std::runtime_error("caught");
    } catch (const std::exception &error) {
        say("role-smoke: exception %s", error.what());
    }

    std::mutex mutex;
    std::condition_variable wake;
    std::unique_lock lock(mutex);
    const auto before = std::chrono::steady_clock::now();
    wake.wait_for(lock, std::chrono::milliseconds(50));
    const std::chrono::duration<double, std::milli> slept = std::chrono::steady_clock::now() - before;
    say("role-smoke: slept %d ms", static_cast<int>(slept.count()));

    std::ifstream file("/system/configs/session.nsh", std::ios::binary);
    const std::string text{std::istreambuf_iterator<char>(file), {}};
    say("role-smoke: file %d bytes", static_cast<int>(text.size()));
    std::error_code error;
    std::filesystem::create_directories("/home/giraffa/state", error);
    std::ofstream("/home/giraffa/state/probe") << "state";
    say("role-smoke: state %d bytes (%s)", static_cast<int>(std::filesystem::file_size("/home/giraffa/state/probe", error)),
        error.message().c_str());

    std::size_t megabytes = 0;
    std::vector<std::vector<char>> blocks;
    try {
        for (; megabytes < 512; megabytes += 16)
            blocks.emplace_back(std::size_t{16} << 20, 1);
    } catch (const std::bad_alloc &) {
    }
    blocks.clear();
    say("role-smoke: heap %d MiB", static_cast<int>(megabytes));

    static nm_session display;
    const nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, NM_DISPLAY_MASTER_BRAND, 0);
    if (!door || nm_session_open(&display, door->handle, kRing) != 0) {
        say("role-smoke: FAIL no display");
        return 1;
    }
    const std::uint64_t ask[4] = {NM_DISPLAY_OP_GET_INFO, 1, 0, 0};
    const std::uint64_t caps[4] = {NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    const int modes[4] = {};
    std::uint64_t reply[4], cap;
    nm_session_call(&display, ask, caps, modes, reply, &cap);
    say("role-smoke: display %dx%d features %d", static_cast<int>(reply[2] & 0xFFFF),
        static_cast<int>(reply[2] >> 16 & 0xFFFF), static_cast<int>(reply[2] >> 40));
    say("role-smoke: seat door %s", nm_tranche_find(NM_ROLE_SERVICE, NM_INPUT_ROLE_OWNER, 0) ? "yes" : "no");
    const bool ok = sum == 10 && text.size() > 0 && megabytes >= 256;
    say(ok ? "ROLE-SMOKE-OK" : "role-smoke: FAIL");
    for (;;)
        std::this_thread::sleep_for(std::chrono::seconds(60));
}
