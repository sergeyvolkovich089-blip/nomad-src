#include <giraffa/backend/vulkan_compositor.hxx>

#include <nanovg_vk.h>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace giraffa::backend {

namespace {

constexpr std::uint32_t kFullscreenVertSpv[] = {
#include "../shaders/fullscreen.vert.inc"
};
constexpr std::uint32_t kKawaseDownFragSpv[] = {
#include "../shaders/kawase_down.frag.inc"
};
constexpr std::uint32_t kKawaseUpFragSpv[] = {
#include "../shaders/kawase_up.frag.inc"
};
constexpr std::uint32_t kBackdropFragSpv[] = {
#include "../shaders/backdrop_composite.frag.inc"
};
constexpr std::uint32_t kLayerFragSpv[] = {
#include "../shaders/layer_composite.frag.inc"
};
constexpr std::uint32_t kPostProcessFragSpv[] = {
#include "../shaders/post_process.frag.inc"
};

struct KawasePC {
  float texel_x;
  float texel_y;
  float offset;
  float pad;
};
static_assert(sizeof(KawasePC) == 16);

struct BackdropPC {
  float rect[4];
  float radii[4];
  float tint[4];
  float viewport[4];
  float clip_rect[4];
  float clip_radii[4];
};
static_assert(sizeof(BackdropPC) == 96);

struct LayerPC {
  float clip_rect[4];
  float clip_radii[4];
  float params[4];
};
static_assert(sizeof(LayerPC) == 48);

struct PostProcessPC {
  float params0[4];
  float params1[4];
};
static_assert(sizeof(PostProcessPC) == 32);

std::uint32_t find_memory_type(VkPhysicalDevice gpu, std::uint32_t type_filter,
                               VkMemoryPropertyFlags properties) {
  VkPhysicalDeviceMemoryProperties mem_props{};
  vkGetPhysicalDeviceMemoryProperties(gpu, &mem_props);
  for (std::uint32_t i = 0; i < mem_props.memoryTypeCount; ++i) {
    if ((type_filter & (1U << i)) != 0 &&
        (mem_props.memoryTypes[i].propertyFlags & properties) == properties) {
      return i;
    }
  }
  return UINT32_MAX;
}

VkShaderModule create_shader(VkDevice dev, const std::uint32_t *words,
                             std::size_t byte_size) {
  VkShaderModuleCreateInfo ci{};
  ci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
  ci.codeSize = byte_size;
  ci.pCode = words;
  VkShaderModule mod = VK_NULL_HANDLE;
  if (vkCreateShaderModule(dev, &ci, nullptr, &mod) != VK_SUCCESS) {
    return VK_NULL_HANDLE;
  }
  return mod;
}

raster::RectF transform_rect_aabb(const raster::Transform2D &m,
                                  raster::RectF r) noexcept {
  const float xs[4] = {r.x, r.x + r.width, r.x + r.width, r.x};
  const float ys[4] = {r.y, r.y, r.y + r.height, r.y + r.height};
  float min_x = 1e30f, min_y = 1e30f, max_x = -1e30f, max_y = -1e30f;
  for (int i = 0; i < 4; ++i) {
    const float tx = m.xx * xs[i] + m.xy * ys[i] + m.x0;
    const float ty = m.yx * xs[i] + m.yy * ys[i] + m.y0;
    min_x = std::min(min_x, tx);
    min_y = std::min(min_y, ty);
    max_x = std::max(max_x, tx);
    max_y = std::max(max_y, ty);
  }
  return raster::RectF{min_x, min_y, std::max(0.0f, max_x - min_x),
                       std::max(0.0f, max_y - min_y)};
}

raster::Radii scale_radii(const raster::Transform2D &m,
                          raster::Radii r) noexcept {
  const float sx = std::hypot(m.xx, m.yx);
  const float sy = std::hypot(m.xy, m.yy);
  const float s = 0.5f * (sx + sy);
  return raster::Radii{r.top_left * s, r.top_right * s, r.bottom_right * s,
                       r.bottom_left * s};
}

} // namespace

VulkanCompositor::~VulkanCompositor() { shutdown(); }

bool VulkanCompositor::initialize(const VulkanCompositorCreateInfo &info) {
  shutdown();
  if (info.gpu == VK_NULL_HANDLE || info.device == VK_NULL_HANDLE ||
      info.queue == VK_NULL_HANDLE || info.cmd_buffers == nullptr ||
      info.current_frame == nullptr || info.frame_count == 0) {
    return false;
  }
  m_Info = info;
  m_Info.width = std::max<std::uint32_t>(1, info.width);
  m_Info.height = std::max<std::uint32_t>(1, info.height);

  if (!create_depth_stencil() || !create_render_passes() ||
      !create_samplers_and_descriptors() || !create_pipelines()) {
    shutdown();
    return false;
  }

  if (!create_image_target(m_Info.width, m_Info.height, m_SceneClearRP,
                           /*with_depth=*/true, m_SceneRT)) {
    shutdown();
    return false;
  }

  for (std::size_t i = 0; i < kBlurLevels; ++i) {
    const std::uint32_t shift = static_cast<std::uint32_t>(i + 1);
    const std::uint32_t mw = std::max<std::uint32_t>(1, m_Info.width >> shift);
    const std::uint32_t mh = std::max<std::uint32_t>(1, m_Info.height >> shift);
    if (!create_image_target(mw, mh, m_BlurRP, /*with_depth=*/false,
                             m_BlurMips[i])) {
      shutdown();
      return false;
    }
  }

  VKNVGCreateInfo nvg_ci{};
  nvg_ci.gpu = m_Info.gpu;
  nvg_ci.device = m_Info.device;
  nvg_ci.renderpass = m_SceneClearRP;
  nvg_ci.cmdBuffer = m_Info.cmd_buffers;
  nvg_ci.swapchainImageCount = m_Info.frame_count;
  nvg_ci.currentFrame = m_Info.current_frame;
  nvg_ci.uploadCmdBuffer = m_Info.upload_cmd;

  m_Nvg = nvgCreateVk(nvg_ci, NVG_ANTIALIAS | NVG_STENCIL_STROKES, m_Info.queue);
  if (m_Nvg == nullptr) {
    shutdown();
    return false;
  }
  m_Canvas = std::make_unique<raster::NanoVGCanvas>(m_Nvg);

  raster::NanoVGBackendHooks hooks{};
  hooks.user_data = this;
  hooks.set_rounded_clips = &VulkanCompositor::hook_set_rounded_clips;
  hooks.set_shadow_mode = &VulkanCompositor::hook_set_shadow_mode;
  hooks.on_push_layer = &VulkanCompositor::hook_push_layer;
  hooks.on_pop_layer = &VulkanCompositor::hook_pop_layer;
  hooks.on_backdrop_blur = &VulkanCompositor::hook_backdrop_blur;
  hooks.on_post_process = &VulkanCompositor::hook_post_process;
  m_Canvas->set_backend_hooks(hooks);

  m_Initialized = true;
  return true;
}

void VulkanCompositor::shutdown() {
  VkDevice dev = m_Info.device;
  if (dev != VK_NULL_HANDLE) {
    vkDeviceWaitIdle(dev);
  }

  m_Canvas.reset();
  if (m_Nvg != nullptr) {
    nvgDeleteVk(m_Nvg);
    m_Nvg = nullptr;
  }

  if (dev != VK_NULL_HANDLE) {
    destroy_image_target(m_SceneRT);
    for (auto &mip : m_BlurMips) {
      destroy_image_target(mip);
    }
    for (auto &layer : m_LayerRTs) {
      destroy_image_target(layer);
    }

    auto kill_pipe = [dev](VkPipeline &p) {
      if (p != VK_NULL_HANDLE) {
        vkDestroyPipeline(dev, p, nullptr);
        p = VK_NULL_HANDLE;
      }
    };
    auto kill_layout = [dev](VkPipelineLayout &l) {
      if (l != VK_NULL_HANDLE) {
        vkDestroyPipelineLayout(dev, l, nullptr);
        l = VK_NULL_HANDLE;
      }
    };
    auto kill_shader = [dev](VkShaderModule &s) {
      if (s != VK_NULL_HANDLE) {
        vkDestroyShaderModule(dev, s, nullptr);
        s = VK_NULL_HANDLE;
      }
    };

    kill_pipe(m_KawaseDownPipe);
    kill_pipe(m_KawaseUpPipe);
    kill_pipe(m_BackdropPipe);
    kill_pipe(m_LayerPipe);
    kill_pipe(m_PostProcessPipe);

    kill_layout(m_KawaseLayout);
    kill_layout(m_BackdropLayout);
    kill_layout(m_LayerLayout);
    kill_layout(m_PostProcessLayout);

    kill_shader(m_FullscreenVert);
    kill_shader(m_KawaseDownFrag);
    kill_shader(m_KawaseUpFrag);
    kill_shader(m_BackdropFrag);
    kill_shader(m_LayerFrag);
    kill_shader(m_PostProcessFrag);

    if (m_TexDescPool != VK_NULL_HANDLE) {
      vkDestroyDescriptorPool(dev, m_TexDescPool, nullptr);
      m_TexDescPool = VK_NULL_HANDLE;
    }
    if (m_TexDescLayout != VK_NULL_HANDLE) {
      vkDestroyDescriptorSetLayout(dev, m_TexDescLayout, nullptr);
      m_TexDescLayout = VK_NULL_HANDLE;
    }
    if (m_LinearSampler != VK_NULL_HANDLE) {
      vkDestroySampler(dev, m_LinearSampler, nullptr);
      m_LinearSampler = VK_NULL_HANDLE;
    }

    auto kill_rp = [dev](VkRenderPass &rp) {
      if (rp != VK_NULL_HANDLE) {
        vkDestroyRenderPass(dev, rp, nullptr);
        rp = VK_NULL_HANDLE;
      }
    };
    kill_rp(m_SceneClearRP);
    kill_rp(m_SceneLoadRP);
    kill_rp(m_BlurRP);
    kill_rp(m_OutputRP);

    if (m_DepthView != VK_NULL_HANDLE) {
      vkDestroyImageView(dev, m_DepthView, nullptr);
      m_DepthView = VK_NULL_HANDLE;
    }
    if (m_DepthImage != VK_NULL_HANDLE) {
      vkDestroyImage(dev, m_DepthImage, nullptr);
      m_DepthImage = VK_NULL_HANDLE;
    }
    if (m_DepthMemory != VK_NULL_HANDLE) {
      vkFreeMemory(dev, m_DepthMemory, nullptr);
      m_DepthMemory = VK_NULL_HANDLE;
    }
  }

  m_LayerStack.clear();
  m_ActiveCmd = VK_NULL_HANDLE;
  m_PassOpen = false;
  m_NvgOpen = false;
  m_Initialized = false;
  m_Info = {};
}

bool VulkanCompositor::register_font(
    raster::FontId font_id, std::string_view name,
    std::span<const std::uint8_t> font_bytes) {
  if (!m_Canvas) {
    return false;
  }
  return m_Canvas->register_font(font_id, name, font_bytes);
}

bool VulkanCompositor::create_depth_stencil() {
  VkImageCreateInfo di{};
  di.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
  di.imageType = VK_IMAGE_TYPE_2D;
  di.format = m_Info.depth_format;
  di.extent = {m_Info.width, m_Info.height, 1};
  di.mipLevels = 1;
  di.arrayLayers = 1;
  di.samples = VK_SAMPLE_COUNT_1_BIT;
  di.tiling = VK_IMAGE_TILING_OPTIMAL;
  di.usage = VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
  if (vkCreateImage(m_Info.device, &di, nullptr, &m_DepthImage) != VK_SUCCESS) {
    return false;
  }

  VkMemoryRequirements mem_req{};
  vkGetImageMemoryRequirements(m_Info.device, m_DepthImage, &mem_req);
  VkMemoryAllocateInfo mai{};
  mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
  mai.allocationSize = mem_req.size;
  mai.memoryTypeIndex = find_memory_type(m_Info.gpu, mem_req.memoryTypeBits,
                                         VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mai.memoryTypeIndex == UINT32_MAX ||
      vkAllocateMemory(m_Info.device, &mai, nullptr, &m_DepthMemory) !=
          VK_SUCCESS ||
      vkBindImageMemory(m_Info.device, m_DepthImage, m_DepthMemory, 0) !=
          VK_SUCCESS) {
    return false;
  }

  VkImageViewCreateInfo div{};
  div.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
  div.image = m_DepthImage;
  div.viewType = VK_IMAGE_VIEW_TYPE_2D;
  div.format = m_Info.depth_format;
  div.subresourceRange.aspectMask =
      VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT;
  div.subresourceRange.levelCount = 1;
  div.subresourceRange.layerCount = 1;
  return vkCreateImageView(m_Info.device, &div, nullptr, &m_DepthView) ==
         VK_SUCCESS;
}

bool VulkanCompositor::create_render_passes() {
  auto make_scene_rp = [&](bool load_color, VkRenderPass &out_rp) -> bool {
    std::array<VkAttachmentDescription, 2> att{};
    att[0].format = VK_FORMAT_R8G8B8A8_UNORM;
    att[0].samples = VK_SAMPLE_COUNT_1_BIT;
    att[0].loadOp =
        load_color ? VK_ATTACHMENT_LOAD_OP_LOAD : VK_ATTACHMENT_LOAD_OP_CLEAR;
    att[0].storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    att[0].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att[0].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att[0].initialLayout = load_color ? VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL
                                      : VK_IMAGE_LAYOUT_UNDEFINED;
    att[0].finalLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;

    att[1].format = m_Info.depth_format;
    att[1].samples = VK_SAMPLE_COUNT_1_BIT;
    att[1].loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    att[1].storeOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att[1].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    att[1].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att[1].initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    att[1].finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;

    VkAttachmentReference cref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkAttachmentReference dref{
        1, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL};

    VkSubpassDescription sub{};
    sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    sub.colorAttachmentCount = 1;
    sub.pColorAttachments = &cref;
    sub.pDepthStencilAttachment = &dref;

    std::array<VkSubpassDependency, 2> deps{};
    deps[0].srcSubpass = VK_SUBPASS_EXTERNAL;
    deps[0].dstSubpass = 0;
    deps[0].srcStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
                           VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT |
                           VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT |
                           VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT;
    deps[0].dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT |
                           VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT |
                           VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT;
    deps[0].srcAccessMask = VK_ACCESS_SHADER_READ_BIT |
                            VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT |
                            VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;
    deps[0].dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_READ_BIT |
                            VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT |
                            VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                            VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;

    deps[1].srcSubpass = 0;
    deps[1].dstSubpass = VK_SUBPASS_EXTERNAL;
    deps[1].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[1].dstStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT;
    deps[1].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[1].dstAccessMask = VK_ACCESS_SHADER_READ_BIT;

    VkRenderPassCreateInfo rpci{};
    rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rpci.attachmentCount = static_cast<std::uint32_t>(att.size());
    rpci.pAttachments = att.data();
    rpci.subpassCount = 1;
    rpci.pSubpasses = &sub;
    rpci.dependencyCount = static_cast<std::uint32_t>(deps.size());
    rpci.pDependencies = deps.data();
    return vkCreateRenderPass(m_Info.device, &rpci, nullptr, &out_rp) ==
           VK_SUCCESS;
  };

  if (!make_scene_rp(false, m_SceneClearRP) ||
      !make_scene_rp(true, m_SceneLoadRP)) {
    return false;
  }

  // Color-only blur mip render pass
  {
    VkAttachmentDescription att{};
    att.format = VK_FORMAT_R8G8B8A8_UNORM;
    att.samples = VK_SAMPLE_COUNT_1_BIT;
    att.loadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    att.finalLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;

    VkAttachmentReference cref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription sub{};
    sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    sub.colorAttachmentCount = 1;
    sub.pColorAttachments = &cref;

    std::array<VkSubpassDependency, 2> deps{};
    deps[0].srcSubpass = VK_SUBPASS_EXTERNAL;
    deps[0].dstSubpass = 0;
    deps[0].srcStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
                           VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].srcAccessMask =
        VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[0].dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;

    deps[1].srcSubpass = 0;
    deps[1].dstSubpass = VK_SUBPASS_EXTERNAL;
    deps[1].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[1].dstStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT;
    deps[1].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[1].dstAccessMask = VK_ACCESS_SHADER_READ_BIT;

    VkRenderPassCreateInfo rpci{};
    rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rpci.attachmentCount = 1;
    rpci.pAttachments = &att;
    rpci.subpassCount = 1;
    rpci.pSubpasses = &sub;
    rpci.dependencyCount = static_cast<std::uint32_t>(deps.size());
    rpci.pDependencies = deps.data();
    if (vkCreateRenderPass(m_Info.device, &rpci, nullptr, &m_BlurRP) !=
        VK_SUCCESS) {
      return false;
    }
  }

  // Final post-process output render pass (swapchain or offscreen readback)
  {
    VkAttachmentDescription att{};
    att.format = m_Info.output_format;
    att.samples = VK_SAMPLE_COUNT_1_BIT;
    att.loadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    att.finalLayout = m_Info.output_final_layout;

    VkAttachmentReference cref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription sub{};
    sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    sub.colorAttachmentCount = 1;
    sub.pColorAttachments = &cref;

    std::array<VkSubpassDependency, 2> deps{};
    deps[0].srcSubpass = VK_SUBPASS_EXTERNAL;
    deps[0].dstSubpass = 0;
    deps[0].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].dstStageMask = VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
                           VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[0].dstAccessMask =
        VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;

    deps[1].srcSubpass = 0;
    deps[1].dstSubpass = VK_SUBPASS_EXTERNAL;
    deps[1].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[1].dstStageMask =
        (m_Info.output_final_layout == VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL)
            ? VK_PIPELINE_STAGE_TRANSFER_BIT
            : VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT;
    deps[1].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[1].dstAccessMask =
        (m_Info.output_final_layout == VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL)
            ? VK_ACCESS_TRANSFER_READ_BIT
            : 0;

    VkRenderPassCreateInfo rpci{};
    rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rpci.attachmentCount = 1;
    rpci.pAttachments = &att;
    rpci.subpassCount = 1;
    rpci.pSubpasses = &sub;
    rpci.dependencyCount = static_cast<std::uint32_t>(deps.size());
    rpci.pDependencies = deps.data();
    if (vkCreateRenderPass(m_Info.device, &rpci, nullptr, &m_OutputRP) !=
        VK_SUCCESS) {
      return false;
    }
  }

  return true;
}

bool VulkanCompositor::create_samplers_and_descriptors() {
  VkSamplerCreateInfo sci{};
  sci.sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO;
  sci.magFilter = VK_FILTER_LINEAR;
  sci.minFilter = VK_FILTER_LINEAR;
  sci.mipmapMode = VK_SAMPLER_MIPMAP_MODE_NEAREST;
  sci.addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
  sci.addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
  sci.addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
  sci.maxAnisotropy = 1.0f;
  sci.borderColor = VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK;
  if (vkCreateSampler(m_Info.device, &sci, nullptr, &m_LinearSampler) !=
      VK_SUCCESS) {
    return false;
  }

  VkDescriptorSetLayoutBinding binding{};
  binding.binding = 0;
  binding.descriptorType = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
  binding.descriptorCount = 1;
  binding.stageFlags = VK_SHADER_STAGE_FRAGMENT_BIT;

  VkDescriptorSetLayoutCreateInfo dsl{};
  dsl.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
  dsl.bindingCount = 1;
  dsl.pBindings = &binding;
  if (vkCreateDescriptorSetLayout(m_Info.device, &dsl, nullptr,
                                  &m_TexDescLayout) != VK_SUCCESS) {
    return false;
  }

  // SceneRT (1) + BlurMips (4) + LayerRTs (4) + headroom
  constexpr std::uint32_t kMaxSets = 16;
  VkDescriptorPoolSize ps{};
  ps.type = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
  ps.descriptorCount = kMaxSets;

  VkDescriptorPoolCreateInfo dp{};
  dp.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
  dp.maxSets = kMaxSets;
  dp.poolSizeCount = 1;
  dp.pPoolSizes = &ps;
  return vkCreateDescriptorPool(m_Info.device, &dp, nullptr, &m_TexDescPool) ==
         VK_SUCCESS;
}

bool VulkanCompositor::create_pipelines() {
  VkDevice dev = m_Info.device;
  m_FullscreenVert =
      create_shader(dev, kFullscreenVertSpv, sizeof(kFullscreenVertSpv));
  m_KawaseDownFrag =
      create_shader(dev, kKawaseDownFragSpv, sizeof(kKawaseDownFragSpv));
  m_KawaseUpFrag =
      create_shader(dev, kKawaseUpFragSpv, sizeof(kKawaseUpFragSpv));
  m_BackdropFrag =
      create_shader(dev, kBackdropFragSpv, sizeof(kBackdropFragSpv));
  m_LayerFrag = create_shader(dev, kLayerFragSpv, sizeof(kLayerFragSpv));
  m_PostProcessFrag =
      create_shader(dev, kPostProcessFragSpv, sizeof(kPostProcessFragSpv));
  if (!m_FullscreenVert || !m_KawaseDownFrag || !m_KawaseUpFrag ||
      !m_BackdropFrag || !m_LayerFrag || !m_PostProcessFrag) {
    return false;
  }

  auto make_layout = [&](std::uint32_t pc_size,
                         VkPipelineLayout &out) -> bool {
    VkPushConstantRange pcr{};
    pcr.stageFlags = VK_SHADER_STAGE_FRAGMENT_BIT;
    pcr.offset = 0;
    pcr.size = pc_size;

    VkPipelineLayoutCreateInfo plci{};
    plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    plci.setLayoutCount = 1;
    plci.pSetLayouts = &m_TexDescLayout;
    plci.pushConstantRangeCount = 1;
    plci.pPushConstantRanges = &pcr;
    return vkCreatePipelineLayout(dev, &plci, nullptr, &out) == VK_SUCCESS;
  };

  if (!make_layout(sizeof(KawasePC), m_KawaseLayout) ||
      !make_layout(sizeof(BackdropPC), m_BackdropLayout) ||
      !make_layout(sizeof(LayerPC), m_LayerLayout) ||
      !make_layout(sizeof(PostProcessPC), m_PostProcessLayout)) {
    return false;
  }

  auto make_fs_pipeline = [&](VkShaderModule frag, VkPipelineLayout layout,
                              VkRenderPass rp, bool premul_blend,
                              bool has_depth_attachment,
                              VkPipeline &out) -> bool {
    VkPipelineShaderStageCreateInfo stages[2]{};
    stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
    stages[0].module = m_FullscreenVert;
    stages[0].pName = "main";
    stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
    stages[1].module = frag;
    stages[1].pName = "main";

    VkPipelineVertexInputStateCreateInfo vi{};
    vi.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;

    VkPipelineInputAssemblyStateCreateInfo ia{};
    ia.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
    ia.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

    VkPipelineViewportStateCreateInfo vp{};
    vp.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
    vp.viewportCount = 1;
    vp.scissorCount = 1;

    VkPipelineRasterizationStateCreateInfo rs{};
    rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
    rs.polygonMode = VK_POLYGON_MODE_FILL;
    rs.cullMode = VK_CULL_MODE_NONE;
    rs.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
    rs.lineWidth = 1.0f;

    VkPipelineMultisampleStateCreateInfo ms{};
    ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
    ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

    VkPipelineDepthStencilStateCreateInfo ds{};
    ds.sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO;
    ds.depthTestEnable = VK_FALSE;
    ds.depthWriteEnable = VK_FALSE;
    ds.stencilTestEnable = VK_FALSE;

    VkPipelineColorBlendAttachmentState cba{};
    cba.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                         VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;
    if (premul_blend) {
      cba.blendEnable = VK_TRUE;
      cba.srcColorBlendFactor = VK_BLEND_FACTOR_ONE;
      cba.dstColorBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
      cba.colorBlendOp = VK_BLEND_OP_ADD;
      cba.srcAlphaBlendFactor = VK_BLEND_FACTOR_ONE;
      cba.dstAlphaBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
      cba.alphaBlendOp = VK_BLEND_OP_ADD;
    }

    VkPipelineColorBlendStateCreateInfo cb{};
    cb.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
    cb.attachmentCount = 1;
    cb.pAttachments = &cba;

    VkDynamicState dyn_states[2] = {VK_DYNAMIC_STATE_VIEWPORT,
                                    VK_DYNAMIC_STATE_SCISSOR};
    VkPipelineDynamicStateCreateInfo dyn{};
    dyn.sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
    dyn.dynamicStateCount = 2;
    dyn.pDynamicStates = dyn_states;

    VkGraphicsPipelineCreateInfo gpci{};
    gpci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
    gpci.stageCount = 2;
    gpci.pStages = stages;
    gpci.pVertexInputState = &vi;
    gpci.pInputAssemblyState = &ia;
    gpci.pViewportState = &vp;
    gpci.pRasterizationState = &rs;
    gpci.pMultisampleState = &ms;
    gpci.pDepthStencilState = has_depth_attachment ? &ds : nullptr;
    gpci.pColorBlendState = &cb;
    gpci.pDynamicState = &dyn;
    gpci.layout = layout;
    gpci.renderPass = rp;
    gpci.subpass = 0;

    return vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gpci, nullptr,
                                     &out) == VK_SUCCESS;
  };

  return make_fs_pipeline(m_KawaseDownFrag, m_KawaseLayout, m_BlurRP, false,
                          false, m_KawaseDownPipe) &&
         make_fs_pipeline(m_KawaseUpFrag, m_KawaseLayout, m_BlurRP, false,
                          false, m_KawaseUpPipe) &&
         make_fs_pipeline(m_BackdropFrag, m_BackdropLayout, m_SceneLoadRP, true,
                          true, m_BackdropPipe) &&
         make_fs_pipeline(m_LayerFrag, m_LayerLayout, m_SceneLoadRP, true, true,
                          m_LayerPipe) &&
         make_fs_pipeline(m_PostProcessFrag, m_PostProcessLayout, m_OutputRP,
                          false, false, m_PostProcessPipe);
}

bool VulkanCompositor::create_image_target(std::uint32_t w, std::uint32_t h,
                                           VkRenderPass rp, bool with_depth,
                                           ImageTarget &out) {
  destroy_image_target(out);
  w = std::max<std::uint32_t>(1, w);
  h = std::max<std::uint32_t>(1, h);

  VkImageCreateInfo ici{};
  ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
  ici.imageType = VK_IMAGE_TYPE_2D;
  ici.format = VK_FORMAT_R8G8B8A8_UNORM;
  ici.extent = {w, h, 1};
  ici.mipLevels = 1;
  ici.arrayLayers = 1;
  ici.samples = VK_SAMPLE_COUNT_1_BIT;
  ici.tiling = VK_IMAGE_TILING_OPTIMAL;
  ici.usage =
      VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT;
  if (vkCreateImage(m_Info.device, &ici, nullptr, &out.image) != VK_SUCCESS) {
    return false;
  }

  VkMemoryRequirements req{};
  vkGetImageMemoryRequirements(m_Info.device, out.image, &req);
  VkMemoryAllocateInfo mai{};
  mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
  mai.allocationSize = req.size;
  mai.memoryTypeIndex = find_memory_type(m_Info.gpu, req.memoryTypeBits,
                                         VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mai.memoryTypeIndex == UINT32_MAX ||
      vkAllocateMemory(m_Info.device, &mai, nullptr, &out.memory) !=
          VK_SUCCESS ||
      vkBindImageMemory(m_Info.device, out.image, out.memory, 0) !=
          VK_SUCCESS) {
    destroy_image_target(out);
    return false;
  }

  VkImageViewCreateInfo iv{};
  iv.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
  iv.image = out.image;
  iv.viewType = VK_IMAGE_VIEW_TYPE_2D;
  iv.format = VK_FORMAT_R8G8B8A8_UNORM;
  iv.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
  iv.subresourceRange.levelCount = 1;
  iv.subresourceRange.layerCount = 1;
  if (vkCreateImageView(m_Info.device, &iv, nullptr, &out.view) != VK_SUCCESS) {
    destroy_image_target(out);
    return false;
  }

  std::array<VkImageView, 2> views{out.view, m_DepthView};
  VkFramebufferCreateInfo fbci{};
  fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
  fbci.renderPass = rp;
  fbci.attachmentCount = with_depth ? 2U : 1U;
  fbci.pAttachments = views.data();
  fbci.width = w;
  fbci.height = h;
  fbci.layers = 1;
  if (vkCreateFramebuffer(m_Info.device, &fbci, nullptr, &out.framebuffer) !=
      VK_SUCCESS) {
    destroy_image_target(out);
    return false;
  }

  VkDescriptorSetAllocateInfo dsai{};
  dsai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
  dsai.descriptorPool = m_TexDescPool;
  dsai.descriptorSetCount = 1;
  dsai.pSetLayouts = &m_TexDescLayout;
  if (vkAllocateDescriptorSets(m_Info.device, &dsai, &out.desc_set) !=
      VK_SUCCESS) {
    destroy_image_target(out);
    return false;
  }

  VkDescriptorImageInfo dii{};
  dii.sampler = m_LinearSampler;
  dii.imageView = out.view;
  dii.imageLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;

  VkWriteDescriptorSet wds{};
  wds.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
  wds.dstSet = out.desc_set;
  wds.dstBinding = 0;
  wds.descriptorCount = 1;
  wds.descriptorType = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
  wds.pImageInfo = &dii;
  vkUpdateDescriptorSets(m_Info.device, 1, &wds, 0, nullptr);

  out.width = w;
  out.height = h;
  return true;
}

void VulkanCompositor::destroy_image_target(ImageTarget &t) {
  VkDevice dev = m_Info.device;
  if (dev != VK_NULL_HANDLE) {
    if (t.framebuffer != VK_NULL_HANDLE) {
      vkDestroyFramebuffer(dev, t.framebuffer, nullptr);
    }
    if (t.view != VK_NULL_HANDLE) {
      vkDestroyImageView(dev, t.view, nullptr);
    }
    if (t.image != VK_NULL_HANDLE) {
      vkDestroyImage(dev, t.image, nullptr);
    }
    if (t.memory != VK_NULL_HANDLE) {
      vkFreeMemory(dev, t.memory, nullptr);
    }
  }
  t = {};
}

bool VulkanCompositor::ensure_layer_target(std::size_t idx) {
  if (idx >= kMaxLayers) {
    return false;
  }
  if (m_LayerRTs[idx].image != VK_NULL_HANDLE) {
    return true;
  }
  return create_image_target(m_Info.width, m_Info.height, m_SceneClearRP,
                             /*with_depth=*/true, m_LayerRTs[idx]);
}

const VulkanCompositor::ImageTarget &
VulkanCompositor::current_target() const noexcept {
  for (auto it = m_LayerStack.rbegin(); it != m_LayerStack.rend(); ++it) {
    if (it->offscreen) {
      return m_LayerRTs[it->rt_index];
    }
  }
  return m_SceneRT;
}

void VulkanCompositor::begin_target_pass(
    const ImageTarget &target, bool clear,
    const std::array<float, 4> &clear_rgba) {
  std::array<VkClearValue, 2> clears{};
  clears[0].color = {{clear_rgba[0], clear_rgba[1], clear_rgba[2], clear_rgba[3]}};
  clears[1].depthStencil = {1.0f, 0};

  VkRenderPassBeginInfo rpbi{};
  rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
  rpbi.renderPass = clear ? m_SceneClearRP : m_SceneLoadRP;
  rpbi.framebuffer = target.framebuffer;
  rpbi.renderArea.extent = {target.width, target.height};
  rpbi.clearValueCount = static_cast<std::uint32_t>(clears.size());
  rpbi.pClearValues = clears.data();

  vkCmdBeginRenderPass(m_ActiveCmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);

  VkViewport vp{0.0f, 0.0f, static_cast<float>(target.width),
                static_cast<float>(target.height), 0.0f, 1.0f};
  vkCmdSetViewport(m_ActiveCmd, 0, 1, &vp);
  VkRect2D sc{{0, 0}, {target.width, target.height}};
  vkCmdSetScissor(m_ActiveCmd, 0, 1, &sc);
  m_PassOpen = true;
}

void VulkanCompositor::end_target_pass() {
  if (m_PassOpen) {
    vkCmdEndRenderPass(m_ActiveCmd);
    m_PassOpen = false;
  }
}

void VulkanCompositor::flush_nvg_pass() {
  if (m_NvgOpen) {
    nvgEndFrame(m_Nvg);
    m_NvgOpen = false;
  }
}

void VulkanCompositor::resume_nvg_pass() {
  if (!m_NvgOpen) {
    nvgBeginFrame(m_Nvg, static_cast<float>(m_Info.width),
                  static_cast<float>(m_Info.height), 1.0f);
    m_NvgOpen = true;
    m_Canvas->reapply_state();
  }
}

void VulkanCompositor::run_dual_kawase_blur(const ImageTarget &source,
                                            float blur_radius,
                                            std::size_t &out_mip_index) {
  const float r = std::clamp(blur_radius, 0.5f, 64.0f);
  std::size_t max_level = 0;
  float offset = 0.0f;
  if (r <= 6.0f) {
    max_level = 0;
    offset = (r / 6.0f) * 1.25f;
  } else if (r <= 14.0f) {
    max_level = 1;
    offset = 0.5f + ((r - 6.0f) / 8.0f) * 1.25f;
  } else if (r <= 28.0f) {
    max_level = 2;
    offset = 0.75f + ((r - 14.0f) / 14.0f) * 1.5f;
  } else {
    max_level = kBlurLevels - 1;
    offset = 1.0f + ((r - 28.0f) / 36.0f) * 1.5f;
  }

  auto draw_blur_pass = [&](const ImageTarget &src, const ImageTarget &dst,
                            VkPipeline pipe, float pass_offset) {
    VkRenderPassBeginInfo rpbi{};
    rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
    rpbi.renderPass = m_BlurRP;
    rpbi.framebuffer = dst.framebuffer;
    rpbi.renderArea.extent = {dst.width, dst.height};
    vkCmdBeginRenderPass(m_ActiveCmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);

    VkViewport vp{0.0f, 0.0f, static_cast<float>(dst.width),
                  static_cast<float>(dst.height), 0.0f, 1.0f};
    vkCmdSetViewport(m_ActiveCmd, 0, 1, &vp);
    VkRect2D sc{{0, 0}, {dst.width, dst.height}};
    vkCmdSetScissor(m_ActiveCmd, 0, 1, &sc);

    vkCmdBindPipeline(m_ActiveCmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);
    vkCmdBindDescriptorSets(m_ActiveCmd, VK_PIPELINE_BIND_POINT_GRAPHICS,
                            m_KawaseLayout, 0, 1, &src.desc_set, 0, nullptr);

    KawasePC pc{};
    pc.texel_x = 1.0f / static_cast<float>(std::max<std::uint32_t>(1, src.width));
    pc.texel_y = 1.0f / static_cast<float>(std::max<std::uint32_t>(1, src.height));
    pc.offset = pass_offset;
    vkCmdPushConstants(m_ActiveCmd, m_KawaseLayout, VK_SHADER_STAGE_FRAGMENT_BIT,
                       0, sizeof(pc), &pc);
    vkCmdDraw(m_ActiveCmd, 3, 1, 0, 0);
    vkCmdEndRenderPass(m_ActiveCmd);
  };

  // Downsample pyramid: source -> Mip[0] -> ... -> Mip[max_level]
  const ImageTarget *cur_src = &source;
  for (std::size_t lvl = 0; lvl <= max_level; ++lvl) {
    draw_blur_pass(*cur_src, m_BlurMips[lvl], m_KawaseDownPipe, offset);
    cur_src = &m_BlurMips[lvl];
  }

  // Upsample pyramid: Mip[max_level] -> ... -> Mip[0]
  for (std::size_t lvl = max_level; lvl > 0; --lvl) {
    draw_blur_pass(m_BlurMips[lvl], m_BlurMips[lvl - 1], m_KawaseUpPipe, offset);
  }
  out_mip_index = 0;
}

void VulkanCompositor::hook_set_rounded_clips(
    void *user_data, std::span<const raster::RoundedClipState> clips) {
  auto *self = static_cast<VulkanCompositor *>(user_data);
  if (self == nullptr || self->m_Nvg == nullptr) {
    return;
  }
  if (clips.empty()) {
    vknvgSetRoundedClip(self->m_Nvg, 0, nullptr);
    return;
  }
  VKNVGRoundedClip vk_clips[2]{};
  const int n = static_cast<int>(std::min<std::size_t>(clips.size(), 2));
  for (int i = 0; i < n; ++i) {
    const auto &c = clips[static_cast<std::size_t>(i)];
    vk_clips[i].xform[0] = c.transform.xx;
    vk_clips[i].xform[1] = c.transform.yx;
    vk_clips[i].xform[2] = c.transform.xy;
    vk_clips[i].xform[3] = c.transform.yy;
    vk_clips[i].xform[4] = c.transform.x0;
    vk_clips[i].xform[5] = c.transform.y0;
    vk_clips[i].x = c.rect.x;
    vk_clips[i].y = c.rect.y;
    vk_clips[i].w = c.rect.width;
    vk_clips[i].h = c.rect.height;
    vk_clips[i].radii[0] = c.radii.top_left;
    vk_clips[i].radii[1] = c.radii.top_right;
    vk_clips[i].radii[2] = c.radii.bottom_right;
    vk_clips[i].radii[3] = c.radii.bottom_left;
  }
  vknvgSetRoundedClip(self->m_Nvg, n, vk_clips);
}

void VulkanCompositor::hook_set_shadow_mode(void *user_data, int mode,
                                            raster::Radii radii) {
  auto *self = static_cast<VulkanCompositor *>(user_data);
  if (self == nullptr || self->m_Nvg == nullptr) {
    return;
  }
  const float r[4] = {radii.top_left, radii.top_right, radii.bottom_right,
                      radii.bottom_left};
  vknvgSetShadowMode(self->m_Nvg, mode, r);
}

void VulkanCompositor::hook_push_layer(void *user_data, raster::RectF bounds,
                                       float opacity,
                                       raster::Radii clip_radius) {
  if (auto *self = static_cast<VulkanCompositor *>(user_data)) {
    self->handle_push_layer(bounds, opacity, clip_radius);
  }
}

void VulkanCompositor::hook_pop_layer(void *user_data) {
  if (auto *self = static_cast<VulkanCompositor *>(user_data)) {
    self->handle_pop_layer();
  }
}

void VulkanCompositor::hook_backdrop_blur(void *user_data,
                                          const raster::BackdropBlur &blur) {
  if (auto *self = static_cast<VulkanCompositor *>(user_data)) {
    self->handle_backdrop_blur(blur);
  }
}

void VulkanCompositor::hook_post_process(
    void *user_data, const raster::PostProcessParams &params) {
  if (auto *self = static_cast<VulkanCompositor *>(user_data)) {
    self->handle_post_process(params);
  }
}

void VulkanCompositor::handle_push_layer(raster::RectF bounds, float opacity,
                                         raster::Radii clip_radius) {
  const float clamped_alpha = std::clamp(opacity, 0.0f, 1.0f);
  std::size_t used_offscreen = 0;
  for (const auto &l : m_LayerStack) {
    if (l.offscreen) {
      ++used_offscreen;
    }
  }

  // Try to allocate an offscreen layer target if under the nesting limit.
  if (used_offscreen < kMaxLayers && ensure_layer_target(used_offscreen)) {
    const raster::Transform2D xf = m_Canvas->current_transform();
    ActiveLayer entry{};
    entry.offscreen = true;
    entry.rt_index = used_offscreen;
    entry.opacity = clamped_alpha;
    if (!bounds.empty()) {
      entry.screen_bounds = transform_rect_aabb(xf, bounds);
      entry.screen_radii = scale_radii(xf, clip_radius);
    }

    flush_nvg_pass();
    end_target_pass();

    m_LayerStack.push_back(entry);
    m_Canvas->begin_offscreen_layer_state();
    begin_target_pass(m_LayerRTs[used_offscreen], /*clear=*/true,
                      {0.0f, 0.0f, 0.0f, 0.0f});
    resume_nvg_pass();
    return;
  }

  // Fallback when nesting exceeds kMaxLayers
  ActiveLayer fallback{};
  fallback.offscreen = false;
  m_LayerStack.push_back(fallback);
  m_Canvas->save();
  if (!bounds.empty()) {
    m_Canvas->clip_rect(bounds, clip_radius);
  }
  if (clamped_alpha < 1.0f) {
    m_Canvas->multiply_opacity(clamped_alpha);
  }
}

void VulkanCompositor::handle_pop_layer() {
  if (m_LayerStack.empty()) {
    return;
  }
  const ActiveLayer top = m_LayerStack.back();
  m_LayerStack.pop_back();

  if (!top.offscreen) {
    m_Canvas->restore();
    return;
  }

  flush_nvg_pass();
  end_target_pass();

  m_Canvas->end_offscreen_layer_state();

  // Resume parent target and composite the completed LayerRT over it.
  const ImageTarget &parent = current_target();
  begin_target_pass(parent, /*clear=*/false, {0.0f, 0.0f, 0.0f, 0.0f});

  const float effective_opacity =
      std::clamp(top.opacity * m_Canvas->current_opacity(), 0.0f, 1.0f);
  if (effective_opacity > 0.0005f) {
    // Honor parent's active scissor bounds via hardware scissor.
    VkRect2D sc{{0, 0}, {parent.width, parent.height}};
    if (const auto sb = m_Canvas->screen_scissor_bounds(); sb.has_value()) {
      const std::int32_t x0 = std::clamp(
          static_cast<std::int32_t>(std::floor(sb->x)), 0,
          static_cast<std::int32_t>(parent.width));
      const std::int32_t y0 = std::clamp(
          static_cast<std::int32_t>(std::floor(sb->y)), 0,
          static_cast<std::int32_t>(parent.height));
      const std::int32_t x1 = std::clamp(
          static_cast<std::int32_t>(std::ceil(sb->x + sb->width)), x0,
          static_cast<std::int32_t>(parent.width));
      const std::int32_t y1 = std::clamp(
          static_cast<std::int32_t>(std::ceil(sb->y + sb->height)), y0,
          static_cast<std::int32_t>(parent.height));
      sc = VkRect2D{{x0, y0},
                    {static_cast<std::uint32_t>(x1 - x0),
                     static_cast<std::uint32_t>(y1 - y0)}};
    }

    if (sc.extent.width > 0 && sc.extent.height > 0) {
      vkCmdSetScissor(m_ActiveCmd, 0, 1, &sc);
      vkCmdBindPipeline(m_ActiveCmd, VK_PIPELINE_BIND_POINT_GRAPHICS,
                        m_LayerPipe);
      vkCmdBindDescriptorSets(m_ActiveCmd, VK_PIPELINE_BIND_POINT_GRAPHICS,
                              m_LayerLayout, 0, 1,
                              &m_LayerRTs[top.rt_index].desc_set, 0, nullptr);

      LayerPC pc{};
      pc.clip_rect[0] = top.screen_bounds.x;
      pc.clip_rect[1] = top.screen_bounds.y;
      pc.clip_rect[2] = top.screen_bounds.width;
      pc.clip_rect[3] = top.screen_bounds.height;
      pc.clip_radii[0] = top.screen_radii.top_left;
      pc.clip_radii[1] = top.screen_radii.top_right;
      pc.clip_radii[2] = top.screen_radii.bottom_right;
      pc.clip_radii[3] = top.screen_radii.bottom_left;
      pc.params[0] = static_cast<float>(parent.width);
      pc.params[1] = static_cast<float>(parent.height);
      pc.params[2] = effective_opacity;
      pc.params[3] = 0.0f;

      vkCmdPushConstants(m_ActiveCmd, m_LayerLayout,
                         VK_SHADER_STAGE_FRAGMENT_BIT, 0, sizeof(pc), &pc);
      vkCmdDraw(m_ActiveCmd, 3, 1, 0, 0);

      VkRect2D full_sc{{0, 0}, {parent.width, parent.height}};
      vkCmdSetScissor(m_ActiveCmd, 0, 1, &full_sc);
    }
  }

  resume_nvg_pass();
}

void VulkanCompositor::handle_backdrop_blur(const raster::BackdropBlur &blur) {
  if (blur.rect.empty()) {
    return;
  }

  const raster::Transform2D xf = m_Canvas->current_transform();
  const raster::RectF screen_rect = transform_rect_aabb(xf, blur.rect);
  if (screen_rect.empty()) {
    return;
  }
  const raster::Radii screen_radii = scale_radii(xf, blur.radius);

  // Flush pending NanoVG geometry and close active render pass so SceneRT is in
  // SHADER_READ_ONLY_OPTIMAL for Dual-Kawase sampling.
  flush_nvg_pass();
  end_target_pass();

  // Always blur m_SceneRT (contains the live desktop + windows behind overlays,
  // even when this blur is drawn inside a fading offscreen LayerRT).
  std::size_t mip_idx = 0;
  run_dual_kawase_blur(m_SceneRT, blur.blur_radius, mip_idx);

  // Resume active render target and draw the frosted glass quad.
  const ImageTarget &dst = current_target();
  begin_target_pass(dst, /*clear=*/false, {0.0f, 0.0f, 0.0f, 0.0f});

  // Restrict rasterization to bounding box intersected with active scissor.
  float sx0 = std::floor(screen_rect.x) - 1.0f;
  float sy0 = std::floor(screen_rect.y) - 1.0f;
  float sx1 = std::ceil(screen_rect.x + screen_rect.width) + 1.0f;
  float sy1 = std::ceil(screen_rect.y + screen_rect.height) + 1.0f;
  if (const auto sb = m_Canvas->screen_scissor_bounds(); sb.has_value()) {
    sx0 = std::max(sx0, std::floor(sb->x));
    sy0 = std::max(sy0, std::floor(sb->y));
    sx1 = std::min(sx1, std::ceil(sb->x + sb->width));
    sy1 = std::min(sy1, std::ceil(sb->y + sb->height));
  }
  const std::int32_t ix0 =
      std::clamp(static_cast<std::int32_t>(sx0), 0,
                 static_cast<std::int32_t>(dst.width));
  const std::int32_t iy0 =
      std::clamp(static_cast<std::int32_t>(sy0), 0,
                 static_cast<std::int32_t>(dst.height));
  const std::int32_t ix1 =
      std::clamp(static_cast<std::int32_t>(sx1), ix0,
                 static_cast<std::int32_t>(dst.width));
  const std::int32_t iy1 =
      std::clamp(static_cast<std::int32_t>(sy1), iy0,
                 static_cast<std::int32_t>(dst.height));

  if (ix1 > ix0 && iy1 > iy0) {
    VkRect2D sc{{ix0, iy0},
                {static_cast<std::uint32_t>(ix1 - ix0),
                 static_cast<std::uint32_t>(iy1 - iy0)}};
    vkCmdSetScissor(m_ActiveCmd, 0, 1, &sc);

    vkCmdBindPipeline(m_ActiveCmd, VK_PIPELINE_BIND_POINT_GRAPHICS,
                      m_BackdropPipe);
    vkCmdBindDescriptorSets(m_ActiveCmd, VK_PIPELINE_BIND_POINT_GRAPHICS,
                            m_BackdropLayout, 0, 1,
                            &m_BlurMips[mip_idx].desc_set, 0, nullptr);

    BackdropPC pc{};
    pc.rect[0] = screen_rect.x;
    pc.rect[1] = screen_rect.y;
    pc.rect[2] = screen_rect.width;
    pc.rect[3] = screen_rect.height;
    pc.radii[0] = screen_radii.top_left;
    pc.radii[1] = screen_radii.top_right;
    pc.radii[2] = screen_radii.bottom_right;
    pc.radii[3] = screen_radii.bottom_left;
    pc.tint[0] = static_cast<float>(blur.tint.r) / 255.0f;
    pc.tint[1] = static_cast<float>(blur.tint.g) / 255.0f;
    pc.tint[2] = static_cast<float>(blur.tint.b) / 255.0f;
    pc.tint[3] = static_cast<float>(blur.tint.a) / 255.0f;
    pc.viewport[0] = static_cast<float>(dst.width);
    pc.viewport[1] = static_cast<float>(dst.height);
    pc.viewport[2] = blur.saturation;
    pc.viewport[3] = blur.rim_alpha;

    const auto rclips = m_Canvas->active_rounded_clips();
    if (!rclips.empty()) {
      const auto &rc = rclips.back();
      const raster::RectF cr = transform_rect_aabb(rc.transform, rc.rect);
      const raster::Radii crad = scale_radii(rc.transform, rc.radii);
      pc.clip_rect[0] = cr.x;
      pc.clip_rect[1] = cr.y;
      pc.clip_rect[2] = cr.width;
      pc.clip_rect[3] = cr.height;
      pc.clip_radii[0] = crad.top_left;
      pc.clip_radii[1] = crad.top_right;
      pc.clip_radii[2] = crad.bottom_right;
      pc.clip_radii[3] = crad.bottom_left;
    }

    vkCmdPushConstants(m_ActiveCmd, m_BackdropLayout,
                       VK_SHADER_STAGE_FRAGMENT_BIT, 0, sizeof(pc), &pc);
    vkCmdDraw(m_ActiveCmd, 3, 1, 0, 0);

    VkRect2D full_sc{{0, 0}, {dst.width, dst.height}};
    vkCmdSetScissor(m_ActiveCmd, 0, 1, &full_sc);
  }

  resume_nvg_pass();
}

void VulkanCompositor::handle_post_process(
    const raster::PostProcessParams &params) {
  m_PostProcess = params;
}

bool VulkanCompositor::record_frame(const raster::DisplayList &display_list,
                                    VkFramebuffer output_framebuffer) {
  if (!m_Initialized || m_Nvg == nullptr || !m_Canvas ||
      output_framebuffer == VK_NULL_HANDLE) {
    return false;
  }

  const std::uint32_t frame_idx = *m_Info.current_frame;
  if (frame_idx >= m_Info.frame_count) {
    return false;
  }

  // Upload/create/delete textures OUTSIDE vkBeginCommandBuffer!
  display_list.upload_images(*m_Canvas);
  m_Canvas->sweep_unused_images(120);

  VkCommandBuffer cmd = m_Info.cmd_buffers[frame_idx];
  vkResetCommandBuffer(cmd, 0);

  VkCommandBufferBeginInfo cbi{};
  cbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
  cbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
  if (vkBeginCommandBuffer(cmd, &cbi) != VK_SUCCESS) {
    return false;
  }

  m_ActiveCmd = cmd;
  m_PassOpen = false;
  m_NvgOpen = false;
  m_LayerStack.clear();
  m_PostProcess = display_list.post_process();

  vknvgBeginHostFrame(m_Nvg);
  m_Canvas->reset_frame_state();

  // 1) Main scene pass into offscreen SceneRT
  begin_target_pass(m_SceneRT, /*clear=*/true, m_Info.clear_color);
  nvgBeginFrame(m_Nvg, static_cast<float>(m_Info.width),
                static_cast<float>(m_Info.height), 1.0f);
  m_NvgOpen = true;

  display_list.replay_commands(*m_Canvas);

  // Gracefully unwind any unclosed layers left by malformed display lists.
  while (!m_LayerStack.empty()) {
    handle_pop_layer();
  }

  flush_nvg_pass();
  end_target_pass();
  vknvgEndHostFrame(m_Nvg);

  // 2) Final GPU post-process pass (SceneRT -> output_framebuffer)
  VkRenderPassBeginInfo out_rp{};
  out_rp.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
  out_rp.renderPass = m_OutputRP;
  out_rp.framebuffer = output_framebuffer;
  out_rp.renderArea.extent = {m_Info.width, m_Info.height};
  vkCmdBeginRenderPass(cmd, &out_rp, VK_SUBPASS_CONTENTS_INLINE);

  VkViewport vp{0.0f, 0.0f, static_cast<float>(m_Info.width),
                static_cast<float>(m_Info.height), 0.0f, 1.0f};
  vkCmdSetViewport(cmd, 0, 1, &vp);
  VkRect2D sc{{0, 0}, {m_Info.width, m_Info.height}};
  vkCmdSetScissor(cmd, 0, 1, &sc);

  vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, m_PostProcessPipe);
  vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS,
                          m_PostProcessLayout, 0, 1, &m_SceneRT.desc_set, 0,
                          nullptr);

  PostProcessPC pc{};
  pc.params0[0] = m_PostProcess.warmth;
  pc.params0[1] = m_PostProcess.brightness;
  pc.params0[2] = m_PostProcess.contrast;
  pc.params0[3] = m_PostProcess.saturation;
  pc.params1[0] = m_PostProcess.vignette;
  pc.params1[1] = m_PostProcess.dither;
  pc.params1[2] = static_cast<float>(m_Info.width);
  pc.params1[3] = static_cast<float>(m_Info.height);
  vkCmdPushConstants(cmd, m_PostProcessLayout, VK_SHADER_STAGE_FRAGMENT_BIT, 0,
                     sizeof(pc), &pc);
  vkCmdDraw(cmd, 3, 1, 0, 0);

  vkCmdEndRenderPass(cmd);
  m_ActiveCmd = VK_NULL_HANDLE;

  return vkEndCommandBuffer(cmd) == VK_SUCCESS;
}

} // namespace giraffa::backend
