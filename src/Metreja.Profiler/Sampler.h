#pragma once

// Stack sampler for Native AOT apps, which cannot load a CLR profiler. The library is loaded into the
// app (LD_PRELOAD, DYLD_INSERT_LIBRARIES or remote LoadLibrary on Windows); when METREJA_SAMPLER_OUTPUT
// is set, a thread samples the stacks of all threads that used CPU since the previous tick and writes
// raw return addresses to a text file that `metreja import` resolves with the executable's symbols.

#include <cstdint>
#include <string>

constexpr uint32_t SAMPLER_MAX_FRAMES = 256;
constexpr uint32_t SAMPLER_DEFAULT_INTERVAL_US = 1000;

struct SamplerConfig
{
    std::string outputPath;
    uint32_t intervalUs = SAMPLER_DEFAULT_INTERVAL_US;
};

struct ThreadStack
{
    uint64_t tid;
    long long timestampNs;
    uint32_t frameCount;
    uintptr_t frames[SAMPLER_MAX_FRAMES]; // innermost first: the interrupted IP, then return addresses
};

typedef void (*ThreadStackCallback)(const ThreadStack& stack, void* context);

// Returns false when METREJA_SAMPLER_OUTPUT is not set.
bool ReadSamplerConfig(SamplerConfig& config);
void StartSampler(const SamplerConfig& config);
void StopSampler();
// Writes buffered samples without stopping the thread; for process exit on Windows, where the sampler
// thread has already been terminated.
void FlushSamplerOnExit();

// Same clock as EventPipe timestamps
long long GetSamplerTimestampNs();

// Platform parts, in platform/sampler_<os>.cpp

bool PalSamplerInitialize(uint32_t intervalUs);
// Called by the sampler thread once per interval: captures (or collects) the stacks of threads running on a CPU.
void PalSampleThreads(ThreadStackCallback callback, void* context);
void PalSamplerShutdown();
void PalSamplerSleep(uint32_t microseconds);
bool PalGetMainModule(uintptr_t& base, std::string& path);
