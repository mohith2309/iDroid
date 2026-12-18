// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room host biometry bridge (kernel/biometric.h): keeps the host's enrollment
// report and one outstanding authentication in the shared arena, so the guest thread
// evaluating a policy can ask the Android app for a prompt and wait for the answer
// while every other process sees the same state.
#include "biometric.h"

#include <time.h>

#include <atomic>
#include <cstring>
#include <new>

#include "log.h"
#include "shm.h"

namespace idroid::biometric {
namespace {

struct Shared {
  shm::Lock lock;
  // Bumped when a request is queued, so hostlink's watcher wakes and sends it.
  std::atomic<uint32_t> request_gen{0};
  // Bumped when a result lands, so the waiting guest thread wakes.
  std::atomic<uint32_t> result_gen{0};
  uint32_t next_seq = 1;
  Request pending{};  // seq 0: nothing outstanding
  Result last{};      // the most recent answer
  Report host{};      // the host's capability report
  uint64_t success_ns = 0;  // CLOCK_MONOTONIC when the owner last authenticated (0: never)
  uint32_t client = 0;      // 1 while a BiometricLink is attached
  uint32_t on = 0;          // 1 once --biometric-socket enabled the bridge
};

Shared* g = nullptr;

uint64_t now_ns() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

// Under g->lock.
bool fresh_locked() {
  if (g->success_ns == 0) return false;
  const uint64_t age = now_ns() - g->success_ns;
  return age < static_cast<uint64_t>(kFreshness.count()) * 1000000000ull;
}

}  // namespace

void init() { g = new (shm::alloc(sizeof(Shared))) Shared(); }

void enable() {
  if (!g) return;
  shm::Hold hold(g->lock);
  g->on = 1;
}

bool enabled() {
  if (!g) return false;
  shm::Hold hold(g->lock);
  return g->on != 0;
}

void set_client_connected(bool connected) {
  if (!g) return;
  {
    shm::Hold hold(g->lock);
    g->client = connected ? 1 : 0;
    if (!connected) {
      // The app went away mid-prompt: fail the outstanding ask rather than leave the
      // guest thread waiting for an answer that cannot come.
      if (g->pending.seq != 0) {
        g->last = Result{kResultMagic, g->pending.seq, kOutcomeError, 0};
        g->pending = Request{};
        g->result_gen.fetch_add(1, std::memory_order_acq_rel);
      }
      g->host = Report{};
    }
  }
  shm::futex_wake_all(&g->result_gen);
}

bool client_connected() {
  if (!g) return false;
  shm::Hold hold(g->lock);
  return g->client != 0;
}

void report(const Report& r) {
  if (!g) return;
  shm::Hold hold(g->lock);
  g->host = r;
}

void current(Report* out) {
  if (!out) return;
  if (!g) { *out = Report{}; return; }
  shm::Hold hold(g->lock);
  *out = g->host;
}

bool available() {
  if (!g) return false;
  shm::Hold hold(g->lock);
  return g->on != 0 && g->client != 0 && g->host.capability == kCapEnrolled;
}

bool recently_authenticated() {
  if (!g) return false;
  shm::Hold hold(g->lock);
  return fresh_locked();
}

uint32_t latest_request_seq() {
  if (!g) return 0;
  shm::Hold hold(g->lock);
  return g->pending.seq;
}

uint32_t request_generation_value() {
  if (!g) return 0;
  return g->request_gen.load(std::memory_order_acquire);
}

std::atomic<uint32_t>* request_generation() { return g ? &g->request_gen : nullptr; }

void wake_request_watchers() {
  if (!g) return;
  shm::futex_wake_all(&g->request_gen);
}

bool next_request(uint32_t after_seq, Request* out, uint32_t* new_cursor) {
  if (!g || !out) return false;
  shm::Hold hold(g->lock);
  if (g->pending.seq == 0 || g->pending.seq <= after_seq) return false;
  *out = g->pending;
  if (new_cursor) *new_cursor = g->pending.seq;
  return true;
}

void deliver(const Result& r) {
  if (!g) return;
  {
    shm::Hold hold(g->lock);
    // A result for a request that already timed out, or for none at all, is dropped:
    // it must not be credited to whatever is outstanding now.
    if (g->pending.seq == 0 || r.seq != g->pending.seq) {
      ILOG(kMissing, "biometric: result for seq %u, pending %u: dropped", r.seq, g->pending.seq);
      return;
    }
    g->last = r;
    if (r.outcome == kOutcomeSuccess) g->success_ns = now_ns();
    g->pending = Request{};
    g->result_gen.fetch_add(1, std::memory_order_acq_rel);
  }
  shm::futex_wake_all(&g->result_gen);
}

uint32_t authenticate() {
  if (!g) return kOutcomeError;
  uint32_t seq = 0;
  uint32_t gen = 0;
  {
    shm::Hold hold(g->lock);
    if (g->on == 0 || g->client == 0 || g->host.capability != kCapEnrolled) return kOutcomeError;
    // One prompt at a time: a second asker waits for the answer to the first rather than
    // stacking prompts the owner would have to dismiss one by one.
    if (g->pending.seq != 0) {
      seq = g->pending.seq;
    } else {
      seq = g->next_seq++;
      if (g->next_seq == 0) g->next_seq = 1;
      g->pending = Request{kRequestMagic, seq, 0, 0};
      g->request_gen.fetch_add(1, std::memory_order_acq_rel);
    }
    gen = g->result_gen.load(std::memory_order_acquire);
  }
  shm::futex_wake_all(&g->request_gen);

  const uint64_t deadline = now_ns() + static_cast<uint64_t>(kPromptTimeout.count()) * 1000000000ull;
  for (;;) {
    {
      shm::Hold hold(g->lock);
      if (g->last.seq == seq) return g->last.outcome;
      gen = g->result_gen.load(std::memory_order_acquire);
    }
    const uint64_t now = now_ns();
    if (now >= deadline) break;
    shm::wait(&g->result_gen, gen, static_cast<int64_t>(deadline - now));
  }

  // Timed out. Ask the host to take the prompt down and stop waiting; a result that
  // arrives later finds no pending request and is dropped.
  {
    shm::Hold hold(g->lock);
    if (g->pending.seq == seq) {
      g->pending = Request{kRequestMagic, seq, 1, 0};
      g->request_gen.fetch_add(1, std::memory_order_acq_rel);
    }
  }
  shm::futex_wake_all(&g->request_gen);
  {
    shm::Hold hold(g->lock);
    if (g->pending.seq == seq && g->pending.op == 1) g->pending = Request{};
  }
  ILOG(kMissing, "biometric: seq %u: no answer in %llds", seq,
       static_cast<long long>(kPromptTimeout.count()));
  return kOutcomeError;
}

}  // namespace idroid::biometric
