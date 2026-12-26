#include <giraffa/wm/animation.hxx>

#include <algorithm>

namespace giraffa::wm {

bool SpringFloat::step(float dt_sec) noexcept {
  if (settled()) {
    value = target;
    velocity = 0.0f;
    return false;
  }

  // Clamp and substep for unconditional stability at any framerate or stall
  float remaining = std::clamp(dt_sec, 0.0f, 0.1f);
  constexpr float kMaxStep = 1.0f / 120.0f;

  while (remaining > 0.0f) {
    const float h = std::min(remaining, kMaxStep);
    const float force = stiffness * (target - value) - damping * velocity;
    velocity += force * h;
    value += velocity * h;
    remaining -= h;
  }

  if (settled()) {
    value = target;
    velocity = 0.0f;
    return false;
  }
  return true;
}

} // namespace giraffa::wm
