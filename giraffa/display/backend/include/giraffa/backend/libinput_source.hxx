#pragma once

#include <giraffa/input/input_source.hxx>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace giraffa::backend {

/// Linux libinput implementation of giraffa::input::IInputSource.
/// Translates hardware evdev/libinput events (mice, touchpads, keyboards) into
/// OS-agnostic giraffa::input::InputEvent using an injectable IKeymap.
///
/// Built with full libinput/libudev support when GIRAFFA_HAS_LIBINPUT=1
/// (install libinput-devel + libudev-devel); otherwise compiles cleanly with
/// is_available() == false so higher layers remain portable.
class LibinputSource final : public input::IInputSource {
public:
  explicit LibinputSource(
      std::shared_ptr<input::IKeymap> keymap = nullptr,
      float output_width = 1920.0f, float output_height = 1080.0f);
  ~LibinputSource() override;

  LibinputSource(const LibinputSource &) = delete;
  LibinputSource &operator=(const LibinputSource &) = delete;

  /// True if compiled with native libinput + libudev support.
  [[nodiscard]] static bool is_compiled_with_libinput() noexcept;

  /// Opens a libinput udev seat context (e.g. "seat0").
  bool open_udev_seat(std::string_view seat_name = "seat0");

  /// Opens a libinput path context and attaches explicit `/dev/input/event*` devices.
  bool open_device_paths(const std::vector<std::string> &device_paths);

  void close() noexcept;
  [[nodiscard]] bool is_open() const noexcept;

  /// File descriptor suitable for poll()/epoll() integration (-1 if unavailable).
  [[nodiscard]] int fd() const noexcept;

  void set_output_size(float width, float height) noexcept;

  /// Non-blocking drain of all pending libinput events into normalized InputEvents.
  void poll_events(std::vector<input::InputEvent> &out_events) override;

private:
  struct Impl;
  std::unique_ptr<Impl> m_Impl;
};

} // namespace giraffa::backend
