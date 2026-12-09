#include "Sampler.h"
#include "platform/pal_io.h"
#include "platform/pal_time.h"
#include <atomic>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

namespace
{
constexpr size_t FLUSH_THRESHOLD = 64 * 1024;
// "s <tid> <tsNs>" plus one " <hex address>" per frame
constexpr size_t MAX_LINE_LENGTH = 64 + SAMPLER_MAX_FRAMES * 20;

struct SamplerState
{
    SamplerConfig config;
    PalFileHandle file = PAL_INVALID_FILE_HANDLE;
    std::vector<char> buffer;
    std::atomic<size_t> bufferUsed{0};
    std::atomic<bool> stopRequested{false};
    std::thread* thread = nullptr;
};

SamplerState* g_sampler = nullptr;
long long g_frequency = 1;

void WriteBuffer(SamplerState& state)
{
    const size_t used = state.bufferUsed.load(std::memory_order_acquire);
    if (used > 0 && state.file != PAL_INVALID_FILE_HANDLE)
    {
        PalWriteFile(state.file, state.buffer.data(), used);
    }
    state.bufferUsed.store(0, std::memory_order_release);
}

void AppendText(SamplerState& state, const char* text, size_t length)
{
    const size_t used = state.bufferUsed.load(std::memory_order_relaxed);
    memcpy(state.buffer.data() + used, text, length);
    // Publish whole lines only, so a flush at process exit never writes half a sample
    state.bufferUsed.store(used + length, std::memory_order_release);
    if (used + length >= FLUSH_THRESHOLD)
    {
        WriteBuffer(state);
    }
}

void OnThreadStack(const ThreadStack& stack, void* context)
{
    auto& state = *static_cast<SamplerState*>(context);
    char line[MAX_LINE_LENGTH];
    int length = snprintf(line, sizeof(line), "s %" PRIu64 " %lld", stack.tid, stack.timestampNs);
    for (uint32_t i = 0; i < stack.frameCount && length > 0 && static_cast<size_t>(length) < sizeof(line) - 20; i++)
    {
        length += snprintf(line + length, sizeof(line) - length, " %" PRIxPTR, stack.frames[i]);
    }
    if (length <= 0)
    {
        return;
    }
    line[length++] = '\n';
    AppendText(state, line, static_cast<size_t>(length));
}

void RunSampler(SamplerState* state)
{
    while (!state->stopRequested.load(std::memory_order_acquire))
    {
        PalSamplerSleep(state->config.intervalUs);
        PalSampleThreads(OnThreadStack, state);
    }
    PalSamplerShutdown();
    // Stacks queued since the last pass
    PalSampleThreads(OnThreadStack, state);
}

std::string ExpandPid(std::string path)
{
    const std::string token = "{pid}";
    const size_t pos = path.find(token);
    if (pos != std::string::npos)
    {
        path.replace(pos, token.size(), std::to_string(PalGetCurrentProcessId()));
    }
    return path;
}
} // namespace

long long GetSamplerTimestampNs()
{
    long long ticks;
    PalQueryPerformanceCounter(ticks);
    return (ticks / g_frequency) * 1000000000LL + ((ticks % g_frequency) * 1000000000LL) / g_frequency;
}

bool ReadSamplerConfig(SamplerConfig& config)
{
    char buffer[4096];
    DWORD length = PalGetEnvironmentVariable("METREJA_SAMPLER_OUTPUT", buffer, sizeof(buffer));
    if (length == 0 || length >= sizeof(buffer))
    {
        return false;
    }
    config.outputPath = ExpandPid(std::string(buffer, length));

    length = PalGetEnvironmentVariable("METREJA_SAMPLE_INTERVAL_US", buffer, sizeof(buffer));
    if (length > 0 && length < sizeof(buffer))
    {
        const long value = strtol(buffer, nullptr, 10);
        if (value > 0)
        {
            config.intervalUs = static_cast<uint32_t>(value);
        }
    }
    return true;
}

void StartSampler(const SamplerConfig& config)
{
    PalQueryPerformanceFrequency(g_frequency);
    if (g_sampler != nullptr || !PalSamplerInitialize(config.intervalUs))
    {
        return;
    }

    auto* state = new SamplerState();
    state->config = config;
    state->buffer.resize(FLUSH_THRESHOLD + MAX_LINE_LENGTH);
    state->file = PalCreateFile(config.outputPath.c_str());
    if (state->file == PAL_INVALID_FILE_HANDLE)
    {
        PalDebugPrint("Metreja: cannot create the sampler output file\n");
        delete state;
        return;
    }

    uintptr_t moduleBase = 0;
    std::string modulePath;
    PalGetMainModule(moduleBase, modulePath);
    char header[4096];
    const int length =
        snprintf(header, sizeof(header), "metreja-samples 1\npid %u\ninterval-us %u\nmodule %" PRIxPTR " %s\n",
                 static_cast<unsigned>(PalGetCurrentProcessId()), config.intervalUs, moduleBase, modulePath.c_str());
    if (length > 0 && static_cast<size_t>(length) < sizeof(header))
    {
        PalWriteFile(state->file, header, static_cast<size_t>(length));
    }

    g_sampler = state;
    // Never deleted: on Windows the thread is gone by the time DLL_PROCESS_DETACH runs, and destroying
    // a joinable std::thread would terminate the process
    state->thread = new std::thread(RunSampler, state);
}

void StopSampler()
{
    SamplerState* state = g_sampler;
    if (state == nullptr)
    {
        return;
    }
    state->stopRequested.store(true, std::memory_order_release);
    if (state->thread != nullptr && state->thread->joinable())
    {
        state->thread->join();
    }
    WriteBuffer(*state);
    PalCloseFile(state->file);
    state->file = PAL_INVALID_FILE_HANDLE;
    g_sampler = nullptr;
}

void FlushSamplerOnExit()
{
    SamplerState* state = g_sampler;
    if (state == nullptr)
    {
        return;
    }
    WriteBuffer(*state);
    PalCloseFile(state->file);
    state->file = PAL_INVALID_FILE_HANDLE;
    g_sampler = nullptr;
}

#ifndef _WIN32
// Runs when the library is loaded with LD_PRELOAD or DYLD_INSERT_LIBRARIES
__attribute__((constructor)) static void StartSamplerOnLoad()
{
    SamplerConfig config;
    if (ReadSamplerConfig(config))
    {
        StartSampler(config);
        atexit(StopSampler);
    }
}
#endif
