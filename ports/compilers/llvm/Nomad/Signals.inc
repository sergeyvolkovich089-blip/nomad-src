//===- Nomad/Signals.inc - Signals on Nomad ---------------------*- C++ -*-===//
//
// A native program gets no signals: a fault or a kill ends it at once. Files
// to be removed on a signal are left behind, as after SIGKILL elsewhere.
//
//===----------------------------------------------------------------------===//

#include "Unix/Unix.h"

using namespace llvm;

static bool printMarkupContext(raw_ostream &, const char *) { return false; }

static std::atomic<void (*)()> InterruptFunction = nullptr;

void sys::RunInterruptHandlers() {
  if (void (*Handler)() = InterruptFunction.exchange(nullptr))
    Handler();
}
void sys::SetInterruptFunction(void (*IF)()) { InterruptFunction = IF; }
void sys::SetInfoSignalFunction(void (*)()) {}
void sys::SetOneShotPipeSignalFunction(void (*)()) {}
void sys::DefaultOneShotPipeSignalHandler() {}

bool sys::RemoveFileOnSignal(StringRef, std::string *) { return false; }
void sys::DontRemoveFileOnSignal(StringRef) {}
void sys::CleanupOnSignal(uintptr_t) {}
void sys::unregisterHandlers() {}
void sys::DisableSystemDialogsOnCrash() {}

void sys::AddSignalHandler(sys::SignalHandlerCallback FnPtr, void *Cookie,
                           bool) {
  insertSignalHandler(FnPtr, Cookie);
}

void sys::PrintStackTrace(raw_ostream &, int) {}
void sys::PrintStackTraceOnErrorSignal(StringRef, bool) {}

static bool findModulesAndOffsets(void **, int, const char **, intptr_t *,
                                  const char *, StringSaver &) {
  return false;
}
