// macOS sampling: once per interval the sampler thread lists the task's threads, suspends each one that is running,
// reads its registers with thread_get_state and walks the frame-pointer chain. The chain is read from the suspended
// thread, so the walk needs no signal and cannot observe a half-updated frame.

#include "../Sampler.h"
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <unistd.h>
#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <cstring>
#include <vector>

namespace
{
// Frames further apart than this are treated as the end of the chain
constexpr uintptr_t MAX_FRAME_SIZE = 16 * 1024 * 1024;

thread_t g_samplerThread = MACH_PORT_NULL;

long long GetMonotonicNs()
{
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<long long>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

bool IsReadable(uintptr_t address, uintptr_t stackLow, uintptr_t stackHigh)
{
    return address >= stackLow && address + sizeof(uintptr_t) <= stackHigh && (address & (sizeof(uintptr_t) - 1)) == 0;
}

// [fp] is the caller's frame pointer, [fp + 8] the return address on both x64 and arm64
void WalkFramePointers(uintptr_t pc, uintptr_t fp, uintptr_t sp, uintptr_t stackLow, uintptr_t stackHigh,
                       ThreadStack& stack)
{
    stack.frameCount = 0;
    stack.frames[stack.frameCount++] = pc;
    while (stack.frameCount < SAMPLER_MAX_FRAMES)
    {
        if (fp < sp || fp - sp > MAX_FRAME_SIZE || !IsReadable(fp, stackLow, stackHigh) ||
            !IsReadable(fp + sizeof(uintptr_t), stackLow, stackHigh))
        {
            break;
        }
        uintptr_t record[2];
        memcpy(record, reinterpret_cast<const void*>(fp), sizeof(record));
        if (record[1] == 0)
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

bool GetThreadId(thread_t thread, uint64_t& tid)
{
    thread_identifier_info_data_t info;
    mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(thread, THREAD_IDENTIFIER_INFO, reinterpret_cast<thread_info_t>(&info), &count) != KERN_SUCCESS)
    {
        return false;
    }
    tid = info.thread_id;
    return true;
}

bool IsRunning(thread_t thread)
{
    thread_basic_info_data_t info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    return thread_info(thread, THREAD_BASIC_INFO, reinterpret_cast<thread_info_t>(&info), &count) == KERN_SUCCESS &&
           (info.run_state == TH_STATE_RUNNING || info.run_state == TH_STATE_UNINTERRUPTIBLE);
}

void CaptureThread(thread_t thread, uint64_t tid, ThreadStack& stack)
{
    // The stack bounds come from the pthread, which thread_info cannot give; 0 means no pthread (kernel or
    // runtime thread), and the walk then stops after the first frame
    uintptr_t stackHigh = 0;
    uintptr_t stackLow = 0;
    if (pthread_t* pthread = pthread_from_mach_thread_np(thread))
    {
        stackHigh = reinterpret_cast<uintptr_t>(pthread_get_stackaddr_np(pthread));
        stackLow = stackHigh - pthread_get_stacksize_np(pthread);
    }

    if (thread_suspend(thread) != KERN_SUCCESS)
    {
        return;
    }
#if defined(__aarch64__)
    arm_thread_state64_t state;
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(thread, ARM_THREAD_STATE64, reinterpret_cast<thread_state_t>(&state), &count) == KERN_SUCCESS)
    {
        WalkFramePointers(arm_thread_state64_get_pc(state), arm_thread_state64_get_fp(state),
                          arm_thread_state64_get_sp(state), stackLow, stackHigh, stack);
    }
#elif defined(__x86_64__)
    x86_thread_state64_t state;
    mach_msg_type_number_t count = x86_THREAD_STATE64_COUNT;
    if (thread_get_state(thread, x86_THREAD_STATE64, reinterpret_cast<thread_state_t>(&state), &count) == KERN_SUCCESS)
    {
        WalkFramePointers(static_cast<uintptr_t>(state.__rip), static_cast<uintptr_t>(state.__rbp),
                          static_cast<uintptr_t>(state.__rsp), stackLow, stackHigh, stack);
    }
#else
#error "Unsupported architecture for the sampler"
#endif

    thread_resume(thread);
    stack.tid = tid;
    stack.timestampNs = GetMonotonicNs();
}
} // namespace

bool PalSamplerInitialize(uint32_t)
{
    g_samplerThread = mach_thread_self();
    return g_samplerThread != MACH_PORT_NULL;
}

void PalSampleThreads(ThreadStackCallback callback, void* context)
{
    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t threadCount = 0;
    if (task_threads(mach_task_self(), &threads, &threadCount) != KERN_SUCCESS)
    {
        return;
    }

    for (mach_msg_type_number_t i = 0; i < threadCount; i++)
    {
        const thread_t thread = threads[i];
        uint64_t tid = 0;
        if (thread == g_samplerThread || !GetThreadId(thread, tid) || !IsRunning(thread))
        {
            mach_port_deallocate(mach_task_self(), thread);
            continue;
        }

        ThreadStack stack = {};
        CaptureThread(thread, tid, stack);
        mach_port_deallocate(mach_task_self(), thread);
        if (stack.frameCount > 0)
        {
            callback(stack, context);
        }
    }
    vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(threads), threadCount * sizeof(thread_t));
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
    for (uint32_t i = 0; i < _dyld_image_count(); i++)
    {
        const mach_header* header = _dyld_get_image_header(i);
        if (header != nullptr && header->filetype == MH_EXECUTE)
        {
            base = reinterpret_cast<uintptr_t>(header);
            path = _dyld_get_image_name(i);
            return true;
        }
    }
    return false;
}
