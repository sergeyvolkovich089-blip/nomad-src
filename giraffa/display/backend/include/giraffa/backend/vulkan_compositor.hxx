#pragma once

#include <vulkan/vulkan.h>

#include <giraffa/raster/canvas.hxx>
#include <giraffa/raster/display_list.hxx>
#include <giraffa/raster/nanovg_canvas.hxx>

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace giraffa::backend {

struct VulkanCompositorCreateInfo {
  VkPhysicalDevice gpu = VK_NULL_HANDLE;
  VkDevice device = VK_NULL_HANDLE;
  VkQueue queue = VK_NULL_HANDLE;
  VkCommandBuffer *cmd_buffers = nullptr;
  VkCommandBuffer upload_cmd = VK_NULL_HANDLE;
  std::uint32_t frame_count = 1;
  std::uint32_t *current_frame = nullptr;
  std::uint32_t width = 1280;
  std::uint32_t height = 720;
  VkFormat output_format = VK_FORMAT_B8G8R8A8_UNORM;
  VkImageLayout output_final_layout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
  VkFormat depth_format = VK_FORMAT_D24_UNORM_S8_UINT;
  std::array<float, 4> clear_color = {0.043f, 0.067f, 0.125f, 1.0f};
};

/// Multi-pass Vulkan 2D compositor engine powering GiraffaDesktop's Phase 1
/// graphics subsystem:
///  - Analytical 4-corner rounded-rect clipping (via upgraded nanovg_vulkan)
///  - Analytical Gaussian 4-corner SDF box shadows
///  - Offscreen render-target layer stack (true group opacity & rounded masks)
///  - Live GPU Dual-Kawase backdrop blur with vibrancy, tint & specular rim
///  - Final GPU post-processing pass (Kelvin Night Light, linear brightness,
///    contrast, saturation, vignette, and 8-bit triangular debanding)
class VulkanCompositor {
public:
  VulkanCompositor() = default;
  ~VulkanCompositor();

  VulkanCompositor(const VulkanCompositor &) = delete;
  VulkanCompositor &operator=(const VulkanCompositor &) = delete;

  bool initialize(const VulkanCompositorCreateInfo &info);
  void shutdown();

  [[nodiscard]] bool initialized() const noexcept { return m_Initialized; }
  [[nodiscard]] VkRenderPass output_render_pass() const noexcept {
    return m_OutputRP;
  }
  [[nodiscard]] raster::NanoVGCanvas *canvas() noexcept {
    return m_Canvas.get();
  }

  bool register_font(raster::FontId font_id, std::string_view name,
                     std::span<const std::uint8_t> font_bytes);

  /// Records all scene, layer, Dual-Kawase blur, and post-process passes into
  /// `cmd_buffers[*current_frame]` targeting `output_framebuffer` (which must
  /// be compatible with `output_render_pass()`).
  /// Caller must wait for fences before calling and submit `cmd` afterward.
  bool record_frame(const raster::DisplayList &display_list,
                    VkFramebuffer output_framebuffer);

private:
  struct ImageTarget {
    VkImage image = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    VkImageView view = VK_NULL_HANDLE;
    VkFramebuffer framebuffer = VK_NULL_HANDLE;
    VkDescriptorSet desc_set = VK_NULL_HANDLE;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
  };

  struct ActiveLayer {
    bool offscreen = false;
    std::size_t rt_index = 0;
    raster::RectF screen_bounds{};
    raster::Radii screen_radii{};
    float opacity = 1.0f;
  };

  static constexpr std::size_t kBlurLevels = 4;
  static constexpr std::size_t kMaxLayers = 4;

  bool create_depth_stencil();
  bool create_render_passes();
  bool create_samplers_and_descriptors();
  bool create_pipelines();
  bool create_image_target(std::uint32_t w, std::uint32_t h,
                           VkRenderPass rp, bool with_depth,
                           ImageTarget &out);
  void destroy_image_target(ImageTarget &t);
  bool ensure_layer_target(std::size_t idx);

  void begin_target_pass(const ImageTarget &target, bool clear,
                         const std::array<float, 4> &clear_rgba);
  void end_target_pass();
  void flush_nvg_pass();
  void resume_nvg_pass();
  const ImageTarget &current_target() const noexcept;

  void run_dual_kawase_blur(const ImageTarget &source, float blur_radius,
                            std::size_t &out_mip_index);

  // NanoVGCanvas backend hook trampolines
  static void hook_set_rounded_clips(
      void *user_data, std::span<const raster::RoundedClipState> clips);
  static void hook_set_shadow_mode(void *user_data, int mode,
                                   raster::Radii radii);
  static void hook_push_layer(void *user_data, raster::RectF bounds,
                              float opacity, raster::Radii clip_radius);
  static void hook_pop_layer(void *user_data);
  static void hook_backdrop_blur(void *user_data,
                                 const raster::BackdropBlur &blur);
  static void hook_post_process(void *user_data,
                                const raster::PostProcessParams &params);

  void handle_push_layer(raster::RectF bounds, float opacity,
                         raster::Radii clip_radius);
  void handle_pop_layer();
  void handle_backdrop_blur(const raster::BackdropBlur &blur);
  void handle_post_process(const raster::PostProcessParams &params);

  VulkanCompositorCreateInfo m_Info{};
  bool m_Initialized = false;

  // Shared depth/stencil attachment for SceneRT and LayerRTs
  VkImage m_DepthImage = VK_NULL_HANDLE;
  VkDeviceMemory m_DepthMemory = VK_NULL_HANDLE;
  VkImageView m_DepthView = VK_NULL_HANDLE;

  // Render passes
  VkRenderPass m_SceneClearRP = VK_NULL_HANDLE;
  VkRenderPass m_SceneLoadRP = VK_NULL_HANDLE;
  VkRenderPass m_BlurRP = VK_NULL_HANDLE;
  VkRenderPass m_OutputRP = VK_NULL_HANDLE;

  // Samplers & descriptor resources for fullscreen shader passes
  VkSampler m_LinearSampler = VK_NULL_HANDLE;
  VkDescriptorSetLayout m_TexDescLayout = VK_NULL_HANDLE;
  VkDescriptorPool m_TexDescPool = VK_NULL_HANDLE;

  // Shader modules & pipelines
  VkShaderModule m_FullscreenVert = VK_NULL_HANDLE;
  VkShaderModule m_KawaseDownFrag = VK_NULL_HANDLE;
  VkShaderModule m_KawaseUpFrag = VK_NULL_HANDLE;
  VkShaderModule m_BackdropFrag = VK_NULL_HANDLE;
  VkShaderModule m_LayerFrag = VK_NULL_HANDLE;
  VkShaderModule m_PostProcessFrag = VK_NULL_HANDLE;

  VkPipelineLayout m_KawaseLayout = VK_NULL_HANDLE;
  VkPipelineLayout m_BackdropLayout = VK_NULL_HANDLE;
  VkPipelineLayout m_LayerLayout = VK_NULL_HANDLE;
  VkPipelineLayout m_PostProcessLayout = VK_NULL_HANDLE;

  VkPipeline m_KawaseDownPipe = VK_NULL_HANDLE;
  VkPipeline m_KawaseUpPipe = VK_NULL_HANDLE;
  VkPipeline m_BackdropPipe = VK_NULL_HANDLE;
  VkPipeline m_LayerPipe = VK_NULL_HANDLE;
  VkPipeline m_PostProcessPipe = VK_NULL_HANDLE;

  // Render targets
  ImageTarget m_SceneRT{};
  std::array<ImageTarget, kBlurLevels> m_BlurMips{};
  std::array<ImageTarget, kMaxLayers> m_LayerRTs{};

  // NanoVG context & canvas
  NVGcontext *m_Nvg = nullptr;
  std::unique_ptr<raster::NanoVGCanvas> m_Canvas;

  // Active frame recording state
  VkCommandBuffer m_ActiveCmd = VK_NULL_HANDLE;
  bool m_PassOpen = false;
  bool m_NvgOpen = false;
  std::vector<ActiveLayer> m_LayerStack;
  raster::PostProcessParams m_PostProcess{};
};

} // namespace giraffa::backend
