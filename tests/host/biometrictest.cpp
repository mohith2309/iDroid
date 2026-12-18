// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of kernel/biometric.cpp, the host biometry bridge's shared state (built for
// Android, run on the device or arm64 Linux via scripts/test-host.sh):
// 1. What the bridge reports as available: off, with no client, and unenrolled.
// 2. A request's round trip: queued by authenticate(), taken by next_request(), answered
//    by deliver(), and the outcome returned to the waiting caller.
// 3. That only a success makes a policy satisfiable, and only while it is fresh.
// 4. That a result for a sequence that is not outstanding is dropped, so a late answer is
//    never credited to a later request.
// 5. That a client going away fails whatever was outstanding instead of leaving it to wait.
#include <unistd.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "../../kernel/biometric.h"
#include "../../kernel/shm.h"

namespace idroid {

uint32_t g_log_mask = 0;

void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}

}  // namespace idroid

namespace bio = idroid::biometric;

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

// Reports the phone as having an enrolled, strong sensor.
static void report_enrolled() {
  bio::Report r{bio::kReportMagic, bio::kCapEnrolled, bio::kKindFace, 1};
  bio::report(r);
}

// Waits for authenticate() on another thread to queue its request, and returns its
// sequence (0 if none appeared).
static uint32_t await_request(uint32_t after) {
  for (int i = 0; i < 2000; ++i) {
    bio::Request req{};
    uint32_t cursor = after;
    if (bio::next_request(after, &req, &cursor)) return req.seq;
    usleep(1000);
  }
  return 0;
}

int main() {
  idroid::shm::init();
  bio::init();

  // 1. Nothing is available before the bridge is switched on.
  check(!bio::enabled(), "the bridge starts off");
  check(!bio::available(), "and nothing is available while it is");
  check(bio::authenticate() == bio::kOutcomeError, "an ask with it off is an error");

  bio::enable();
  check(bio::enabled(), "--biometric-socket switches it on");
  check(!bio::available(), "but with no client attached nothing can be asked");

  bio::set_client_connected(true);
  check(bio::client_connected(), "the Android client attaches");
  check(!bio::available(), "and until it reports a sensor there is still nothing to ask");

  // An unenrolled or unusable sensor is not something to raise a prompt for.
  bio::Report none{bio::kReportMagic, bio::kCapUnenrolled, bio::kKindFingerprint, 0};
  bio::report(none);
  check(!bio::available(), "an unenrolled sensor is not available");
  check(bio::authenticate() == bio::kOutcomeError, "and asking it is an error");

  report_enrolled();
  check(bio::available(), "an enrolled sensor is");
  bio::Report got{};
  bio::current(&got);
  check(got.capability == bio::kCapEnrolled && got.kind == bio::kKindFace && got.strong == 1,
        "and the host's report is what the guest reads");

  // 2 and 3. A success is returned to the caller and makes a policy satisfiable.
  check(!bio::recently_authenticated(), "no authentication has happened yet");
  {
    std::atomic<uint32_t> outcome{0xffffffff};
    std::thread t([&] { outcome.store(bio::authenticate()); });
    const uint32_t seq = await_request(0);
    check(seq != 0, "authenticate() queues a request for the host");
    bio::Result ok{bio::kResultMagic, seq, bio::kOutcomeSuccess, 0};
    bio::deliver(ok);
    t.join();
    check(outcome.load() == bio::kOutcomeSuccess, "and the owner's success reaches the caller");
  }
  check(bio::recently_authenticated(), "a fresh success satisfies a policy");

  // 4. An answer to nothing, or to something already answered, is dropped.
  bio::Result stale{bio::kResultMagic, 9999, bio::kOutcomeSuccess, 0};
  bio::deliver(stale);
  check(bio::latest_request_seq() == 0, "a result for no outstanding request is dropped");

  // 5. A refusal is returned as itself and does not satisfy anything.
  {
    std::atomic<uint32_t> outcome{0xffffffff};
    std::thread t([&] { outcome.store(bio::authenticate()); });
    const uint32_t seq = await_request(0);
    check(seq != 0, "a second ask queues its own request");
    bio::Result no{bio::kResultMagic, seq, bio::kOutcomeFailed, 0};
    bio::deliver(no);
    t.join();
    check(outcome.load() == bio::kOutcomeFailed, "a refusal is returned as a refusal");
  }

  // 6. The app going away answers whatever was outstanding rather than leaving it waiting.
  {
    std::atomic<uint32_t> outcome{0xffffffff};
    std::thread t([&] { outcome.store(bio::authenticate()); });
    const uint32_t seq = await_request(0);
    check(seq != 0, "a third ask queues its own request");
    bio::set_client_connected(false);
    t.join();
    check(outcome.load() == bio::kOutcomeError, "the client going away fails the ask");
  }
  check(!bio::available(), "and with it gone nothing is available again");

  if (failures) {
    fprintf(stderr, "biometrictest: %d failed\n", failures);
    return 1;
  }
  printf("biometrictest: all ok\n");
  return 0;
}
