#pragma once

#include <giraffa/raster/canvas.hxx>

#include <cmath>
#include <cstdint>
#include <string>

namespace giraffa::wm {

/// Critically/under-damped harmonic spring for smooth, interruptible UI motion.
/// Completely dt-independent (substeps automatically if dt is large).
struct SpringFloat {
  float value = 0.0f;
  float target = 0.0f;
  float velocity = 0.0f;
  float stiffness = 260.0f; // Higher = snappier
  float damping = 28.0f;    // ~2*sqrt(stiffness) for critically damped
  float epsilon = 0.01f;

  SpringFloat() = default;
  explicit SpringFloat(float initial, float k = 260.0f, float d = 28.0f,
                       float eps = 0.01f) noexcept
      : value(initial), target(initial), stiffness(k), damping(d),
        epsilon(eps) {}

  void snap(float v) noexcept {
    value = v;
    target = v;
    velocity = 0.0f;
  }

  void set_target(float t) noexcept { target = t; }

  [[nodiscard]] bool settled() const noexcept {
    return std::abs(target - value) <= epsilon &&
           std::abs(velocity) <= epsilon * 2.0f;
  }

  /// Advances the spring by `dt_sec` seconds. Returns true if still animating.
  bool step(float dt_sec) noexcept;
};

struct SpringRect {
  SpringFloat x;
  SpringFloat y;
  SpringFloat width;
  SpringFloat height;

  SpringRect() = default;
  explicit SpringRect(raster::RectF r, float k = 240.0f,
                      float d = 28.0f) noexcept
      : x(r.x, k, d, 0.25f), y(r.y, k, d, 0.25f), width(r.width, k, d, 0.25f),
        height(r.height, k, d, 0.25f) {}

  void snap(raster::RectF r) noexcept {
    x.snap(r.x);
    y.snap(r.y);
    width.snap(r.width);
    height.snap(r.height);
  }

  void set_target(raster::RectF r) noexcept {
    x.set_target(r.x);
    y.set_target(r.y);
    width.set_target(r.width);
    height.set_target(r.height);
  }

  [[nodiscard]] raster::RectF current() const noexcept {
    return raster::RectF{x.value, y.value, width.value, height.value};
  }

  [[nodiscard]] raster::RectF target() const noexcept {
    return raster::RectF{x.target, y.target, width.target, height.target};
  }

  [[nodiscard]] bool settled() const noexcept {
    return x.settled() && y.settled() && width.settled() && height.settled();
  }

  bool step(float dt_sec) noexcept {
    const bool a = x.step(dt_sec);
    const bool b = y.step(dt_sec);
    const bool c = width.step(dt_sec);
    const bool d = height.step(dt_sec);
    return a || b || c || d;
  }
};

/// Per-window animated visual state maintained by WindowManager.
struct WindowVisualState {
  SpringRect rect;
  SpringFloat opacity{0.0f, 220.0f, 26.0f, 0.005f};
  SpringFloat scale{0.94f, 280.0f, 28.0f, 0.002f};
  SpringFloat elevation{8.0f, 200.0f, 24.0f, 0.1f};
  bool closing = false;
  bool lifted = false;

  bool step(float dt_sec) noexcept {
    const bool a = rect.step(dt_sec);
    const bool b = opacity.step(dt_sec);
    const bool c = scale.step(dt_sec);
    const bool d = elevation.step(dt_sec);
    return a || b || c || d;
  }

  [[nodiscard]] bool settled() const noexcept {
    return rect.settled() && opacity.settled() && scale.settled() &&
           elevation.settled();
  }
};

/// Expanding confirmation pulse ring drawn over a drop target when a Live Transfer succeeds.
struct DropPulseEffect {
  raster::RectF target_rect;
  raster::Color color{34, 197, 94, 255};
  float elapsed = 0.0f;
  float duration = 0.45f;

  [[nodiscard]] bool finished() const noexcept { return elapsed >= duration; }
  [[nodiscard]] float progress() const noexcept {
    return duration > 0.0f ? std::min(1.0f, elapsed / duration) : 1.0f;
  }
};

/// Tactile floating drag pill rendered under the cursor during Live Drag.
/// Tilts slightly proportional to horizontal pointer velocity.
struct DragGhostEffect {
  bool active = false;
  float x = 0.0f;
  float y = 0.0f;
  SpringFloat tilt_rad{0.0f, 180.0f, 20.0f, 0.002f};
  SpringFloat opacity{0.0f, 260.0f, 26.0f, 0.01f};
  std::string label;
  std::string object_type;
};

} // namespace giraffa::wm
