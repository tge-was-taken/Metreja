// Linux sampling: once per interval the sampler thread sends SIGPROF to each thread that used at least half an
// interval of CPU since the previous tick, so idle threads are not woken. The handler walks the frame-pointer
// chain of the interrupted context on the thread itself and queues the stack for the sampler thread.
// Per-thread CPU-time timers would avoid the polling but only fire at the kernel tick rate (4 ms at HZ=250).

#include "../Sampler.h"
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <dirent.h>
#include <link.h>
#include <linux/membarrier.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <ucontext.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace
{
constexpr int SAMPLE_SIGNAL = SIGPROF;
constexpr long long THREAD_LIST_REFRESH_NS = 10 * 1000 * 1000;
// Frames further apart than this are treated as the end of the chain
constexpr uintptr_t MAX_FRAME_SIZE = 16 * 1024 * 1024;
constexpr uint32_t QUEUE_SIZE = 256; // power of two

// Bounded multi-producer queue (Vyukov): signal handlers enqueue, the sampler thread dequeues. Lock-free, so
// it is safe in a signal handler; a full queue drops the sample.
struct QueueCell
{
    std::atomic<uint32_t> sequence;
    long long cpuNsAfter; // thread CPU time when the handler finished, so its own cost is not counted as work
    ThreadStack stack;
};

struct SampleQueue
{
    QueueCell cells[QUEUE_SIZE];
    std::atomic<uint32_t> enqueuePos{0};
    uint32_t dequeuePos = 0;
};

SampleQueue* g_queue = nullptr;
pid_t g_pid = 0;
uint32_t g_intervalUs = SAMPLER_DEFAULT_INTERVAL_US;

long long GetMonotonicNs()
{
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<long long>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

// The kernel's encoding of a per-thread CPU clock: (~tid << 3) | CPUCLOCK_PERTHREAD_MASK | CPUCLOCK_SCHED
clockid_t GetThreadCpuClock(pid_t tid) { return static_cast<clockid_t>((~static_cast<unsigned>(tid) << 3) | 4 | 2); }

long long GetCpuNs(clockid_t clock)
{
    timespec ts;
    if (clock_gettime(clock, &ts) != 0)
    {
        return -1;
    }
    return static_cast<long long>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

// Reads memory that may be unmapped without faulting: process_vm_readv on the own process returns EFAULT
bool ReadWords(uintptr_t address, uintptr_t* words, size_t count)
{
    iovec local = {words, count * sizeof(uintptr_t)};
    iovec remote = {reinterpret_cast<void*>(address), count * sizeof(uintptr_t)};
    return process_vm_readv(g_pid, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(local.iov_len);
}

void WalkFramePointers(uintptr_t pc, uintptr_t fp, uintptr_t sp, ThreadStack& stack)
{
    stack.frameCount = 0;
    stack.frames[stack.frameCount++] = pc;
    while (stack.frameCount < SAMPLER_MAX_FRAMES)
    {
        if (fp < sp || fp - sp > MAX_FRAME_SIZE || (fp & (sizeof(uintptr_t) - 1)) != 0)
        {
            break;
        }
        // [fp] is the caller's frame pointer, [fp + 8] the return address on both x64 and arm64
        uintptr_t record[2];
        if (!ReadWords(fp, record, 2) || record[1] == 0)
        {
            break;
        }
        stack.frames[stack.frameCount++] = record[1];
        if (record[0] <= fp)
        {
            break;
        }
        sp = fp;
        fp = record[0];
    }
}

QueueCell* ReserveCell(uint32_t& pos)
{
    pos = g_queue->enqueuePos.load(std::memory_order_relaxed);
    for (;;)
    {
        QueueCell& cell = g_queue->cells[pos & (QUEUE_SIZE - 1)];
        const uint32_t sequence = cell.sequence.load(std::memory_order_acquire);
        const int32_t difference = static_cast<int32_t>(sequence - pos);
        if (difference == 0)
        {
            if (g_queue->enqueuePos.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed))
            {
                return &cell;
            }
        }
        else if (difference < 0)
        {
            return nullptr;
        }
        else
        {
            pos = g_queue->enqueuePos.load(std::memory_order_relaxed);
        }
    }
}

void HandleSampleSignal(int, siginfo_t*, void* context)
{
    const int savedErrno = errno;
    uint32_t pos;
    QueueCell* cell = ReserveCell(pos);
    if (cell != nullptr)
    {
        const auto* uc = static_cast<const ucontext_t*>(context);
#if defined(__x86_64__)
        const uintptr_t pc = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RIP]);
        const uintptr_t fp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RBP]);
        const uintptr_t sp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);
#elif defined(__aarch64__)
        const uintptr_t pc = static_cast<uintptr_t>(uc->uc_mcontext.pc);
        const uintptr_t fp = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);
        const uintptr_t sp = static_cast<uintptr_t>(uc->uc_mcontext.sp);
#else
#error "Unsupported architecture for the sampler"
#endif
        WalkFramePointers(pc, fp, sp, cell->stack);
        cell->stack.tid = static_cast<uint64_t>(syscall(SYS_gettid));
        cell->stack.timestampNs = GetMonotonicNs();
        cell->cpuNsAfter = GetCpuNs(CLOCK_THREAD_CPUTIME_ID);
        cell->sequence.store(pos + 1, std::memory_order_release);
    }
    errno = savedErrno;
}

struct ThreadCpu
{
    long long cpuNs;
    bool seen;
};

// Heap-allocated and never freed: static destructors run at exit while the sampler thread may still be running
std::unordered_map<pid_t, ThreadCpu>* g_threads = nullptr;
long long g_lastRefreshNs = 0;
pid_t g_samplerTid = 0;

void RefreshThreadList()
{
    for (auto& [tid, thread] : *g_threads)
    {
        thread.seen = false;
    }

    DIR* dir = opendir("/proc/self/task");
    if (dir != nullptr)
    {
        while (dirent* entry = readdir(dir))
        {
            const pid_t tid = static_cast<pid_t>(strtol(entry->d_name, nullptr, 10));
            if (tid > 0 && tid != g_samplerTid)
            {
                auto [it, added] = g_threads->try_emplace(tid, ThreadCpu{0, true});
                it->second.seen = true;
            }
        }
        closedir(dir);
    }

    std::erase_if(*g_threads, [](const auto& item) { return !item.second.seen; });
}

int FindMainModule(dl_phdr_info* info, size_t, void* data)
{
    // The first entry is the main program
    *static_cast<uintptr_t*>(data) = static_cast<uintptr_t>(info->dlpi_addr);
    return 1;
}
} // namespace

bool PalSamplerInitialize(uint32_t intervalUs)
{
    g_pid = getpid();
    g_intervalUs = intervalUs;
    g_queue = new SampleQueue();
    g_threads = new std::unordered_map<pid_t, ThreadCpu>();

    // The .NET runtime registers for expedited membarrier at startup. In a process that already has a second
    // thread the registration waits for an RCU grace period (about 20 ms on WSL2), so register while the
    // process is still single-threaded; the runtime's call then returns at once.
    syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0);
    for (uint32_t i = 0; i < QUEUE_SIZE; i++)
    {
        g_queue->cells[i].sequence.store(i, std::memory_order_relaxed);
    }

    struct sigaction action = {};
    action.sa_sigaction = HandleSampleSignal;
    action.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&action.sa_mask);
    return sigaction(SAMPLE_SIGNAL, &action, nullptr) == 0;
}

void PalSampleThreads(ThreadStackCallback callback, void* context)
{
    if (g_samplerTid == 0)
    {
        g_samplerTid = static_cast<pid_t>(syscall(SYS_gettid));
    }

    // Stacks from the previous tick
    for (;;)
    {
        const uint32_t pos = g_queue->dequeuePos;
        QueueCell& cell = g_queue->cells[pos & (QUEUE_SIZE - 1)];
        if (cell.sequence.load(std::memory_order_acquire) != pos + 1)
        {
            break;
        }
        auto it = g_threads->find(static_cast<pid_t>(cell.stack.tid));
        if (it != g_threads->end() && cell.cpuNsAfter > it->second.cpuNs)
        {
            it->second.cpuNs = cell.cpuNsAfter;
        }
        callback(cell.stack, context);
        cell.sequence.store(pos + QUEUE_SIZE, std::memory_order_release);
        g_queue->dequeuePos = pos + 1;
    }

    const long long now = GetMonotonicNs();
    if (now - g_lastRefreshNs > THREAD_LIST_REFRESH_NS)
    {
        RefreshThreadList();
        g_lastRefreshNs = now;
    }

    const long long minCpuNs = static_cast<long long>(g_intervalUs) * 1000 / 2;
    for (auto& [tid, thread] : *g_threads)
    {
        const long long cpuNs = GetCpuNs(GetThreadCpuClock(tid));
        if (cpuNs < 0 || cpuNs - thread.cpuNs < minCpuNs)
        {
            continue;
        }
        thread.cpuNs = cpuNs;
        syscall(SYS_tgkill, g_pid, tid, SAMPLE_SIGNAL);
    }
}

void PalSamplerShutdown() {}

void PalSamplerSleep(uint32_t microseconds)
{
    timespec ts = {static_cast<time_t>(microseconds / 1000000), static_cast<long>(microseconds % 1000000) * 1000};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
    {
    }
}

bool PalGetMainModule(uintptr_t& base, std::string& path)
{
    dl_iterate_phdr(FindMainModule, &base);
    char buffer[4096];
    const ssize_t length = readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
    if (length <= 0)
    {
        return false;
    }
    path.assign(buffer, static_cast<size_t>(length));
    return true;
}
