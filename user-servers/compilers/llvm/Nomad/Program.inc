//===- Nomad/Program.inc - Starting programs on Nomad -----------*- C++ -*-===//
//
// SRV.Exec starts a program from its file, its arguments and its environment;
// there is no fork and no exec. The output of a child goes to a pipe that
// Wait empties into our own output: a child has no window of its own.
//
//===----------------------------------------------------------------------===//

#include "Unix/Unix.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Config/config.h"
#include "llvm/Support/Errc.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/raw_ostream.h"
#include <map>
#include <nomad/native-process.h>

namespace llvm {

using namespace sys;

ProcessInfo::ProcessInfo() : Pid(0), ReturnCode(0) {}

ErrorOr<std::string> sys::findProgramByName(StringRef Name,
                                            ArrayRef<StringRef> Paths) {
  assert(!Name.empty() && "Must have a name!");
  if (Name.contains('/'))
    return std::string(Name);

  SmallVector<StringRef, 16> EnvironmentPaths;
  if (Paths.empty())
    if (const char *PathEnv = std::getenv("PATH")) {
      SplitString(PathEnv, EnvironmentPaths, ":");
      Paths = EnvironmentPaths;
    }

  for (StringRef Path : Paths) {
    if (Path.empty())
      continue;
    SmallString<128> FilePath(Path);
    sys::path::append(FilePath, Name);
    if (sys::fs::can_execute(FilePath.c_str()))
      return std::string(FilePath);
  }
  return errc::no_such_file_or_directory;
}

// The reading ends of the running children's output, by pid.
static std::map<procid_t, uintptr_t> &outputs() {
  static std::map<procid_t, uintptr_t> Map;
  return Map;
}

static std::vector<const char *> pointers(const std::vector<std::string> &Rows) {
  std::vector<const char *> List;
  for (const std::string &Row : Rows)
    List.push_back(Row.c_str());
  List.push_back(nullptr);
  return List;
}

} // namespace llvm

static bool Execute(ProcessInfo &PI, StringRef Program,
                    ArrayRef<StringRef> Args,
                    std::optional<ArrayRef<StringRef>> Env,
                    ArrayRef<std::optional<StringRef>> Redirects,
                    unsigned MemoryLimit, std::string *ErrMsg,
                    BitVector *AffinityMask, bool DetachProcess) {
  if (!llvm::sys::fs::exists(Program)) {
    if (ErrMsg)
      *ErrMsg = std::string("Executable \"") + Program.str() +
                std::string("\" doesn't exist!");
    return false;
  }
  if (any_of(Redirects, [](auto &Path) { return Path && !Path->empty(); })) {
    if (ErrMsg)
      *ErrMsg = "cannot redirect a program's streams to files";
    return false;
  }

  std::vector<std::string> ArgRows(Args.begin(), Args.end()), EnvRows;
  if (Env)
    EnvRows.assign(Env->begin(), Env->end());
  std::vector<const char *> Argv = pointers(ArgRows), Envp = pointers(EnvRows);

  uint32_t Pid = 0;
  uintptr_t Output = 0;
  const bool Quiet = Redirects.size() == 3 && Redirects[1] && Redirects[2];
  if (int Error = __nomad_rt_spawn(
          Program.str().c_str(), Argv.data(),
          Env ? Envp.data() : const_cast<const char *const *>(environ),
          &Output, &Pid))
    return !MakeErrMsg(ErrMsg, "cannot start " + Program.str(), Error);
  if (Quiet) {
    __nomad_rt_output_close(Output);
    Output = 0;
  }
  PI.Pid = static_cast<procid_t>(Pid);
  PI.Process = PI.Pid;
  if (Output)
    outputs()[PI.Pid] = Output;
  return true;
}

namespace llvm {

ProcessInfo llvm::sys::Wait(const ProcessInfo &PI,
                            std::optional<unsigned> SecondsToWait,
                            std::string *ErrMsg,
                            std::optional<ProcessStatistics> *ProcStat,
                            bool Polling) {
  assert(PI.Pid && "invalid pid to wait on, process not started?");
  if (ProcStat)
    ProcStat->reset();

  // A look: the child may be waiting for room in the pipe, so an answer of
  // "still running" is only certain to change once somebody waits for good.
  const bool Look = SecondsToWait && *SecondsToWait == 0;
  if (!Look) {
    auto It = outputs().find(PI.Pid);
    if (It != outputs().end()) {
      char Buffer[4096];
      for (ssize_t N; (N = __nomad_rt_output_read(It->second, Buffer,
                                                  sizeof(Buffer))) > 0;)
        (void)!::write(STDERR_FILENO, Buffer, static_cast<size_t>(N));
      __nomad_rt_output_close(It->second);
      outputs().erase(It);
    }
  }

  ProcessInfo Result;
  bool Done = false;
  int Code = 0;
  if (int Error = __nomad_rt_wait(static_cast<uint32_t>(PI.Pid), Look, &Done,
                                  &Code)) {
    MakeErrMsg(ErrMsg, "Error waiting for child process", Error);
    Result.ReturnCode = -1;
    return Result;
  }
  if (!Done)
    return Result; // Pid 0: still running
  Result.Pid = PI.Pid;
  Result.Process = PI.Process;
  Result.ReturnCode = Code < 0 ? -2 : Code;
  if (Code < 0 && ErrMsg)
    *ErrMsg = Code == -1 ? "the program was killed" : "the program crashed";
  return Result;
}

std::error_code llvm::sys::ChangeStdinMode(fs::OpenFlags) {
  return std::error_code();
}
std::error_code llvm::sys::ChangeStdoutMode(fs::OpenFlags) {
  return std::error_code();
}
std::error_code llvm::sys::ChangeStdinToBinary() { return std::error_code(); }
std::error_code llvm::sys::ChangeStdoutToBinary() { return std::error_code(); }

std::error_code
llvm::sys::writeFileWithEncoding(StringRef FileName, StringRef Contents,
                                 WindowsEncodingMethod) {
  std::error_code EC;
  llvm::raw_fd_ostream OS(FileName, EC, llvm::sys::fs::OF_TextWithCRLF);
  if (EC)
    return EC;
  OS << Contents;
  return OS.has_error() ? make_error_code(errc::io_error) : EC;
}

// The arguments, the environment and the directory share one small record
// (PM_ARGV_MAX, 2048 bytes); past it the caller writes a response file.
bool llvm::sys::commandLineFitsWithinSystemLimits(StringRef Program,
                                                  ArrayRef<StringRef> Args) {
  size_t Used = Program.size() + 1 + 256; // the directory and the streams
  for (StringRef Arg : Args)
    Used += Arg.size() + 1;
  for (char **Row = environ; Row && *Row; ++Row)
    Used += strlen(*Row) + 1;
  return Used <= 2048;
}

} // namespace llvm
