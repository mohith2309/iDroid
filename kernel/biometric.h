// SPDX-License-Identifier: GPL-3.0-or-later

// Host biometry bridge for iOS's device-owner authentication (Face ID / Touch ID).
//
// iDroid has no Secure Enclave and no passcode, so the Apple Credential Manager
// stand-in (kernel/acm.h) answers every device-owner policy as unsatisfied: an app
// that asks LocalAuthentication to authenticate the owner is told no credential is
// set (LAErrorPasscodeNotSet) and falls back to its own gate, or hides the feature.
//
// The phone iDroid runs on has biometric hardware of its own, and Android will
// authenticate its owner against it on request. This bridge carries that: ikernel
// asks over --biometric-socket, the Android app raises the platform BiometricPrompt,
// and the owner presents the finger or face that phone already trusts. A policy is
// answered satisfied only for an authentication that Android reported successful and
// that is still fresh; nothing here fabricates a result, and a host that is absent,
// unenrolled, or that fails or cancels leaves the existing unsatisfied answer in
// place.
//
// What this is not: the guest's own biometry. No face or fingerprint data crosses the
// socket -- Android matches against its own enrolled templates in its own TEE and
// reports only whether it matched. ikernel keeps no template, no image, and no
// identity, and because there is no Secure Enclave a result here is not attested and
// cannot unwrap a key the SEP would hold (AKS still refuses biometry ACLs,
// kernel/aks.h).
#pragma once
#include <atomic>
#include <chrono>
#include <cstdint>

namespace idroid::biometric {

inline constexpr uint32_t kReportMagic = 0x4D424449;   // 'IDBM' host -> ikernel, enrollment
inline constexpr uint32_t kRequestMagic = 0x52424449;  // 'IDBR' ikernel -> host, authenticate
inline constexpr uint32_t kResultMagic = 0x41424449;   // 'IDBA' host -> ikernel, outcome

// How long a successful authentication satisfies a policy for. LocalAuthentication
// evaluates a policy and acts on the verdict at once, so this only has to outlive the
// round trip through coreauthd; it is deliberately short so a stale success cannot
// answer a later, unrelated request.
inline constexpr std::chrono::seconds kFreshness{30};

// How long ikernel waits for the owner to answer a prompt before giving up and leaving
// the policy unsatisfied. Android's prompt has no deadline of its own.
inline constexpr std::chrono::seconds kPromptTimeout{60};

// What the host says about the phone's biometry, in a 16-byte 'IDBM' record. Sent when
// it changes and to a client that connects, so a guest that asks before the app is up
// sees "none" rather than waiting.
enum Capability : uint32_t {
  kCapNone = 0,        // no biometric hardware, or none this app may use
  kCapUnavailable = 1, // hardware present but unusable now (hardware busy, locked out)
  kCapUnenrolled = 2,  // hardware present and usable, owner has enrolled nothing
  kCapEnrolled = 3,    // hardware present, usable, and enrolled: a prompt can be raised
};

// Which sensor Android reports, so iOS is told about the kind of biometry that
// actually guards the phone rather than a fixed guess.
enum Kind : uint32_t {
  kKindUnknown = 0,
  kKindFingerprint = 1,
  kKindFace = 2,
};

struct Report {
  uint32_t magic;       // kReportMagic
  uint32_t capability;  // Capability
  uint32_t kind;        // Kind
  uint32_t strong;      // 1 = Android BIOMETRIC_STRONG (Class 3), 0 = weak or unknown
};
static_assert(sizeof(Report) == 16);

// ikernel's ask, a 16-byte 'IDBR' record. `seq` is monotonic and non-zero; the host
// answers with the same seq so a result that arrives after a timeout is discarded
// rather than credited to the next request.
struct Request {
  uint32_t magic;  // kRequestMagic
  uint32_t seq;    // monotonic request sequence (> 0)
  uint32_t op;     // 0 = authenticate, 1 = cancel the prompt for `seq`
  uint32_t flags;  // reserved (0)
};
static_assert(sizeof(Request) == 16);

enum Outcome : uint32_t {
  kOutcomeSuccess = 0,   // Android matched the owner
  kOutcomeFailed = 1,    // presented and did not match, or retries ran out
  kOutcomeCancelled = 2, // owner dismissed the prompt
  kOutcomeLockout = 3,   // too many failures; the sensor is refusing for now
  kOutcomeError = 4,     // the prompt could not be raised
};

struct Result {
  uint32_t magic;    // kResultMagic
  uint32_t seq;      // the Request this answers
  uint32_t outcome;  // Outcome
  uint32_t code;     // Android's own error code, for the log (0 if none)
};
static_assert(sizeof(Result) == 16);

// Allocates shared arena state; call once before the first fork.
void init();

// Marks the bridge active (called when --biometric-socket is given, before iokit::init()).
void enable();
bool enabled();

// Tracks whether the Android BiometricLink client is attached.
void set_client_connected(bool connected);
bool client_connected();

// The host's latest capability report.
void report(const Report& r);
void current(Report* out);

// True where the phone can raise a prompt right now: the bridge is on, a client is
// attached, and the host last reported kCapEnrolled.
bool available();

// Asks the owner to authenticate and waits for the answer, at most kPromptTimeout.
// Returns the outcome; kOutcomeError where no prompt could be asked for at all.
// Called from the guest thread handling the policy, so it blocks that thread only.
uint32_t authenticate();

// True where an authentication succeeded within kFreshness. The policy answer reads
// this rather than re-prompting, so one prompt satisfies the evaluation that raised it
// even when coreauthd asks more than once for the same decision.
bool recently_authenticated();

// Request queue hooks used by hostlink::serve_biometric to forward asks to the client
// and results back.
uint32_t latest_request_seq();
bool next_request(uint32_t after_seq, Request* out, uint32_t* new_cursor);
void deliver(const Result& r);
void wake_request_watchers();
uint32_t request_generation_value();
// The arena word a watcher waits on, so hostlink blocks rather than polls. Null before init().
std::atomic<uint32_t>* request_generation();

}  // namespace idroid::biometric
