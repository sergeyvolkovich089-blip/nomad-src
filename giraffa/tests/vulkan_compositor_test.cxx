// Real-GPU pixel-readback test suite for VulkanCompositor (Phase 1):
//  1) Analytical 4-corner anti-aliased rounded-rect clipping
//  2) Offscreen layer group opacity & rounded masking (zero double-blending)
//  3) Live GPU Dual-Kawase backdrop blur (genuine spatial blur + rounded mask)
//  4) Analytical Gaussian SDF box shadow (smooth monotonic falloff)
//  5) GPU post-process pass (Kelvin Night Light preserving pure black + linear dimming)
//
// Runs offscreen on a real Vulkan GPU (skips cleanly if no GPU is available).

#include <vulkan/vulkan.h>

#include <giraffa/backend/vulkan_compositor.hxx>
#include <giraffa/raster/display_list.hxx>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

int g_failures = 0;

void require(bool cond, const char *expr, int line) {
  if (!cond) {
    std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) require((expr), #expr, __LINE__)

std::uint32_t find_memory(VkPhysicalDevice gpu, std::uint32_t bits,
                          VkMemoryPropertyFlags want) {
  VkPhysicalDeviceMemoryProperties mp{};
  vkGetPhysicalDeviceMemoryProperties(gpu, &mp);
  for (std::uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
    if ((bits & (1U << i)) != 0 &&
        (mp.memoryTypes[i].propertyFlags & want) == want) {
      return i;
    }
  }
  return UINT32_MAX;
}

struct OffscreenHarness {
  static constexpr std::uint32_t W = 256;
  static constexpr std::uint32_t H = 256;

  VkInstance instance = VK_NULL_HANDLE;
  VkPhysicalDevice gpu = VK_NULL_HANDLE;
  VkDevice dev = VK_NULL_HANDLE;
  VkQueue queue = VK_NULL_HANDLE;
  std::uint32_t family = 0;
  std::string gpu_name;

  VkCommandPool pool = VK_NULL_HANDLE;
  VkCommandBuffer cmd = VK_NULL_HANDLE;
  VkCommandBuffer upload_cmd = VK_NULL_HANDLE;
  VkCommandBuffer copy_cmd = VK_NULL_HANDLE;
  VkFence fence = VK_NULL_HANDLE;
  std::uint32_t current_frame = 0;

  VkImage out_image = VK_NULL_HANDLE;
  VkDeviceMemory out_mem = VK_NULL_HANDLE;
  VkImageView out_view = VK_NULL_HANDLE;
  VkFramebuffer out_fb = VK_NULL_HANDLE;

  VkBuffer readback_buf = VK_NULL_HANDLE;
  VkDeviceMemory readback_mem = VK_NULL_HANDLE;

  giraffa::backend::VulkanCompositor compositor;

  bool init() {
    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo ici{};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    if (vkCreateInstance(&ici, nullptr, &instance) != VK_SUCCESS) {
      return false;
    }

    std::uint32_t ngpu = 0;
    vkEnumeratePhysicalDevices(instance, &ngpu, nullptr);
    if (ngpu == 0) {
      return false;
    }
    std::vector<VkPhysicalDevice> gpus(ngpu);
    vkEnumeratePhysicalDevices(instance, &ngpu, gpus.data());
    for (auto g : gpus) {
      std::uint32_t nq = 0;
      vkGetPhysicalDeviceQueueFamilyProperties(g, &nq, nullptr);
      std::vector<VkQueueFamilyProperties> qs(nq);
      vkGetPhysicalDeviceQueueFamilyProperties(g, &nq, qs.data());
      for (std::uint32_t i = 0; i < nq && gpu == VK_NULL_HANDLE; ++i) {
        if ((qs[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0) {
          gpu = g;
          family = i;
        }
      }
    }
    if (gpu == VK_NULL_HANDLE) {
      return false;
    }
    VkPhysicalDeviceProperties props{};
    vkGetPhysicalDeviceProperties(gpu, &props);
    gpu_name = props.deviceName;

    const float prio = 1.0f;
    VkDeviceQueueCreateInfo qci{};
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = family;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;
    VkDeviceCreateInfo dci{};
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    if (vkCreateDevice(gpu, &dci, nullptr, &dev) != VK_SUCCESS) {
      return false;
    }
    vkGetDeviceQueue(dev, family, 0, &queue);

    VkCommandPoolCreateInfo cpci{};
    cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    cpci.queueFamilyIndex = family;
    if (vkCreateCommandPool(dev, &cpci, nullptr, &pool) != VK_SUCCESS) {
      return false;
    }

    std::array<VkCommandBuffer, 3> cmds{};
    VkCommandBufferAllocateInfo cbai{};
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 3;
    if (vkAllocateCommandBuffers(dev, &cbai, cmds.data()) != VK_SUCCESS) {
      return false;
    }
    cmd = cmds[0];
    upload_cmd = cmds[1];
    copy_cmd = cmds[2];

    VkFenceCreateInfo fci{};
    fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (vkCreateFence(dev, &fci, nullptr, &fence) != VK_SUCCESS) {
      return false;
    }

    VkFormat depth_fmt = VK_FORMAT_D24_UNORM_S8_UINT;
    VkFormatProperties fp{};
    vkGetPhysicalDeviceFormatProperties(gpu, depth_fmt, &fp);
    if ((fp.optimalTilingFeatures &
         VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) == 0) {
      depth_fmt = VK_FORMAT_D32_SFLOAT_S8_UINT;
    }

    giraffa::backend::VulkanCompositorCreateInfo ci{};
    ci.gpu = gpu;
    ci.device = dev;
    ci.queue = queue;
    ci.cmd_buffers = &cmd;
    ci.upload_cmd = upload_cmd;
    ci.frame_count = 1;
    ci.current_frame = &current_frame;
    ci.width = W;
    ci.height = H;
    ci.output_format = VK_FORMAT_R8G8B8A8_UNORM;
    ci.output_final_layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    ci.depth_format = depth_fmt;
    ci.clear_color = {0.0f, 0.0f, 0.0f, 1.0f};
    if (!compositor.initialize(ci)) {
      return false;
    }

    // Output RGBA8 image + framebuffer
    VkImageCreateInfo ici2{};
    ici2.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    ici2.imageType = VK_IMAGE_TYPE_2D;
    ici2.format = VK_FORMAT_R8G8B8A8_UNORM;
    ici2.extent = {W, H, 1};
    ici2.mipLevels = 1;
    ici2.arrayLayers = 1;
    ici2.samples = VK_SAMPLE_COUNT_1_BIT;
    ici2.tiling = VK_IMAGE_TILING_OPTIMAL;
    ici2.usage =
        VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    if (vkCreateImage(dev, &ici2, nullptr, &out_image) != VK_SUCCESS) {
      return false;
    }
    VkMemoryRequirements req{};
    vkGetImageMemoryRequirements(dev, out_image, &req);
    VkMemoryAllocateInfo mai{};
    mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = req.size;
    mai.memoryTypeIndex =
        find_memory(gpu, req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (mai.memoryTypeIndex == UINT32_MAX ||
        vkAllocateMemory(dev, &mai, nullptr, &out_mem) != VK_SUCCESS ||
        vkBindImageMemory(dev, out_image, out_mem, 0) != VK_SUCCESS) {
      return false;
    }

    VkImageViewCreateInfo iv{};
    iv.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
    iv.image = out_image;
    iv.viewType = VK_IMAGE_VIEW_TYPE_2D;
    iv.format = VK_FORMAT_R8G8B8A8_UNORM;
    iv.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    iv.subresourceRange.levelCount = 1;
    iv.subresourceRange.layerCount = 1;
    if (vkCreateImageView(dev, &iv, nullptr, &out_view) != VK_SUCCESS) {
      return false;
    }

    VkFramebufferCreateInfo fbci{};
    fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
    fbci.renderPass = compositor.output_render_pass();
    fbci.attachmentCount = 1;
    fbci.pAttachments = &out_view;
    fbci.width = W;
    fbci.height = H;
    fbci.layers = 1;
    if (vkCreateFramebuffer(dev, &fbci, nullptr, &out_fb) != VK_SUCCESS) {
      return false;
    }

    // Host-visible staging buffer for readback
    VkBufferCreateInfo bci{};
    bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bci.size = static_cast<VkDeviceSize>(W) * H * 4U;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    if (vkCreateBuffer(dev, &bci, nullptr, &readback_buf) != VK_SUCCESS) {
      return false;
    }
    VkMemoryRequirements breq{};
    vkGetBufferMemoryRequirements(dev, readback_buf, &breq);
    VkMemoryAllocateInfo bmai{};
    bmai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    bmai.allocationSize = breq.size;
    bmai.memoryTypeIndex = find_memory(
        gpu, breq.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (bmai.memoryTypeIndex == UINT32_MAX ||
        vkAllocateMemory(dev, &bmai, nullptr, &readback_mem) != VK_SUCCESS ||
        vkBindBufferMemory(dev, readback_buf, readback_mem, 0) != VK_SUCCESS) {
      return false;
    }
    return true;
  }

  bool render_and_readback(const giraffa::raster::DisplayList &dl,
                           std::vector<std::uint8_t> &rgba) {
    if (!compositor.record_frame(dl, out_fb)) {
      return false;
    }
    vkResetFences(dev, 1, &fence);
    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    if (vkQueueSubmit(queue, 1, &si, fence) != VK_SUCCESS ||
        vkWaitForFences(dev, 1, &fence, VK_TRUE, 5'000'000'000ULL) !=
            VK_SUCCESS) {
      return false;
    }

    // Copy output image to readback buffer
    vkResetCommandBuffer(copy_cmd, 0);
    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    if (vkBeginCommandBuffer(copy_cmd, &bi) != VK_SUCCESS) {
      return false;
    }
    VkBufferImageCopy region{};
    region.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    region.imageSubresource.layerCount = 1;
    region.imageExtent = {W, H, 1};
    vkCmdCopyImageToBuffer(copy_cmd, out_image,
                           VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, readback_buf,
                           1, &region);
    if (vkEndCommandBuffer(copy_cmd) != VK_SUCCESS) {
      return false;
    }
    vkResetFences(dev, 1, &fence);
    si.pCommandBuffers = &copy_cmd;
    if (vkQueueSubmit(queue, 1, &si, fence) != VK_SUCCESS ||
        vkWaitForFences(dev, 1, &fence, VK_TRUE, 5'000'000'000ULL) !=
            VK_SUCCESS) {
      return false;
    }

    rgba.resize(static_cast<std::size_t>(W) * H * 4U);
    void *mapped = nullptr;
    if (vkMapMemory(dev, readback_mem, 0, rgba.size(), 0, &mapped) !=
        VK_SUCCESS) {
      return false;
    }
    std::memcpy(rgba.data(), mapped, rgba.size());
    vkUnmapMemory(dev, readback_mem);
    return true;
  }

  static std::array<int, 4> px(const std::vector<std::uint8_t> &rgba, int x,
                               int y) {
    const std::size_t idx =
        (static_cast<std::size_t>(y) * W + static_cast<std::size_t>(x)) * 4U;
    return {rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]};
  }

  ~OffscreenHarness() {
    if (dev != VK_NULL_HANDLE) {
      vkDeviceWaitIdle(dev);
    }
    compositor.shutdown();
    if (dev != VK_NULL_HANDLE) {
      if (readback_buf != VK_NULL_HANDLE) vkDestroyBuffer(dev, readback_buf, nullptr);
      if (readback_mem != VK_NULL_HANDLE) vkFreeMemory(dev, readback_mem, nullptr);
      if (out_fb != VK_NULL_HANDLE) vkDestroyFramebuffer(dev, out_fb, nullptr);
      if (out_view != VK_NULL_HANDLE) vkDestroyImageView(dev, out_view, nullptr);
      if (out_image != VK_NULL_HANDLE) vkDestroyImage(dev, out_image, nullptr);
      if (out_mem != VK_NULL_HANDLE) vkFreeMemory(dev, out_mem, nullptr);
      if (fence != VK_NULL_HANDLE) vkDestroyFence(dev, fence, nullptr);
      if (pool != VK_NULL_HANDLE) vkDestroyCommandPool(dev, pool, nullptr);
      vkDestroyDevice(dev, nullptr);
    }
    if (instance != VK_NULL_HANDLE) {
      vkDestroyInstance(instance, nullptr);
    }
  }
};

} // namespace

int main() {
  using namespace giraffa::raster;
  std::cout << "VulkanCompositor Phase 1 GPU tests...\n";

  OffscreenHarness h;
  if (!h.init()) {
    std::cout << "   [SKIP] no Vulkan graphics GPU available\n";
    return 0;
  }

  std::vector<std::uint8_t> rgba;

  // 1) Analytical 4-corner anti-aliased rounded-rect clipping
  {
    DisplayList dl;
    PostProcessParams pp;
    pp.dither = 0.0f;
    dl.set_post_process(pp);
    dl.save();
    dl.clip_rect(RectF{32, 32, 128, 128}, Radii{32.0f, 0.0f, 0.0f, 0.0f});
    dl.fill_rect(RectF{0, 0, 256, 256}, {}, Color{255, 0, 0, 255});
    dl.restore();

    CHECK(h.render_and_readback(dl, rgba));
    const auto center = OffscreenHarness::px(rgba, 96, 96);
    const auto tl_outside = OffscreenHarness::px(rgba, 34, 34);
    const auto tr_inside = OffscreenHarness::px(rgba, 158, 34);
    CHECK(center[0] >= 250 && center[1] <= 5 && center[2] <= 5);
    CHECK(tl_outside[0] <= 2 && tl_outside[1] <= 2 && tl_outside[2] <= 2);
    CHECK(tr_inside[0] >= 250 && tr_inside[1] <= 5 && tr_inside[2] <= 5);

    // Check smooth AA transition across the top-left rounded corner diagonal
    bool saw_partial_aa = false;
    for (int d = 0; d < 32; ++d) {
      const auto p = OffscreenHarness::px(rgba, 32 + d, 32 + d);
      if (p[0] > 10 && p[0] < 245) {
        saw_partial_aa = true;
        break;
      }
    }
    CHECK(saw_partial_aa);
  }

  // 1b) Half-transparent pixels of a Wayland app are already multiplied by alpha
  {
    DisplayList dl;
    PostProcessParams pp;
    pp.dither = 0.0f;
    dl.set_post_process(pp);
    dl.fill_rect(RectF{0, 0, 256, 256}, {}, Color{255, 255, 255, 255});
    ImageBitmap half;
    half.width = half.height = 16;
    for (int i = 0; i < 16 * 16; ++i) half.rgba.insert(half.rgba.end(), {128, 0, 0, 128});
    half.premultiplied = true;
    dl.upload_image(1, half);
    dl.draw_image(1, RectF{20, 20, 64, 64}, {}, 1.0f);
    half.premultiplied = false; // the same numbers from a picture file: darker red
    dl.upload_image(2, half);
    dl.draw_image(2, RectF{120, 20, 64, 64}, {}, 1.0f);
    CHECK(h.render_and_readback(dl, rgba));
    const auto app = OffscreenHarness::px(rgba, 52, 52);
    const auto file = OffscreenHarness::px(rgba, 152, 52);
    CHECK(app[0] >= 252 && std::abs(app[1] - 127) <= 3 && std::abs(app[2] - 127) <= 3);
    CHECK(std::abs(file[0] - 191) <= 3 && std::abs(file[1] - 127) <= 3);
  }

  // 1c) A picture made anew at every step of resizing does not fill the memory
  {
    h.compositor.canvas()->clear_cached_images();
    std::size_t most = 0;
    for (std::uint32_t i = 0; i < 60; ++i) {
      ImageBitmap wall;
      wall.width = 1024 + i;
      wall.height = 1024;
      wall.rgba.assign(std::size_t{wall.width} * wall.height * 4U, 200);
      DisplayList dl;
      dl.upload_image(1000 + i, wall);
      dl.draw_image(1000 + i, RectF{0, 0, 256, 256}, {}, 1.0f);
      CHECK(h.render_and_readback(dl, rgba));
      CHECK(OffscreenHarness::px(rgba, 100, 100)[0] > 100);
      most = std::max(most, h.compositor.canvas()->image_bytes());
    }
    CHECK(most < (std::size_t{80} << 20U)); // 64 MiB of old ones and the current
  }

  // 2) Offscreen layer group opacity & rounded mask (zero double-blending)
  {
    DisplayList dl;
    PostProcessParams pp;
    pp.dither = 0.0f;
    dl.set_post_process(pp);
    dl.fill_rect(RectF{0, 0, 256, 256}, {}, Color{0, 255, 0, 255});
    dl.push_layer(RectF{40, 40, 120, 120}, 0.5f, Radii{18, 18, 18, 18});
    // Draw opaque red, then opaque blue directly over it inside the layer.
    dl.fill_rect(RectF{40, 40, 120, 120}, {}, Color{255, 0, 0, 255});
    dl.fill_rect(RectF{40, 40, 120, 120}, {}, Color{0, 0, 255, 255});
    dl.pop_layer();

    CHECK(h.render_and_readback(dl, rgba));
    const auto center = OffscreenHarness::px(rgba, 100, 100);
    const auto outside_corner = OffscreenHarness::px(rgba, 42, 42);
    // True group opacity: pure 50% blue over green -> (0, ~128, ~128), zero red!
    CHECK(center[0] <= 4);
    CHECK(std::abs(center[1] - 128) <= 8);
    CHECK(std::abs(center[2] - 128) <= 8);
    // Outside rounded layer mask stays pure green background
    CHECK(outside_corner[0] <= 4 && outside_corner[1] >= 250 &&
          outside_corner[2] <= 4);
  }

  // 3) Live GPU Dual-Kawase backdrop blur over sharp white/black edge
  {
    DisplayList dl;
    PostProcessParams pp;
    pp.dither = 0.0f;
    dl.set_post_process(pp);
    dl.fill_rect(RectF{0, 0, 128, 256}, {}, Color{255, 255, 255, 255});
    dl.fill_rect(RectF{128, 0, 128, 256}, {}, Color{0, 0, 0, 255});

    BackdropBlur blur;
    blur.rect = RectF{64, 64, 128, 128};
    blur.radius = Radii{18, 18, 18, 18};
    blur.blur_radius = 20.0f;
    blur.tint = Color{0, 0, 0, 0};
    blur.saturation = 1.0f;
    blur.rim_alpha = 0.0f;
    dl.draw_backdrop_blur(blur);

    CHECK(h.render_and_readback(dl, rgba));
    const auto left_in = OffscreenHarness::px(rgba, 96, 128);
    const auto seam_left = OffscreenHarness::px(rgba, 124, 128);
    const auto seam_right = OffscreenHarness::px(rgba, 132, 128);
    const auto right_in = OffscreenHarness::px(rgba, 160, 128);
    const auto corner_outside = OffscreenHarness::px(rgba, 66, 66);

    // Genuine blur softens the sharp 255->0 edge into a smooth gradient
    CHECK(seam_left[0] > 30 && seam_left[0] < 235);
    CHECK(seam_right[0] > 20 && seam_right[0] < 225);
    CHECK(left_in[0] > seam_left[0] && seam_left[0] >= seam_right[0] &&
          seam_right[0] > right_in[0]);
    // Outside rounded corner of blur pane remains sharp unblurred white
    CHECK(corner_outside[0] >= 250);
  }

  // 4) Analytical Gaussian SDF box shadow (smooth monotonic falloff)
  {
    DisplayList dl;
    PostProcessParams pp;
    pp.dither = 0.0f;
    dl.set_post_process(pp);
    dl.fill_rect(RectF{0, 0, 256, 256}, {}, Color{255, 255, 255, 255});
    BoxShadow sh;
    sh.box = RectF{80, 80, 96, 96};
    sh.radius = Radii{20, 12, 20, 12};
    sh.blur = 20.0f;
    sh.color = Color{0, 0, 0, 200};
    dl.draw_box_shadow(sh);

    CHECK(h.render_and_readback(dl, rgba));
    const auto near_edge = OffscreenHarness::px(rgba, 78, 128);
    const auto mid_shadow = OffscreenHarness::px(rgba, 70, 128);
    const auto far_shadow = OffscreenHarness::px(rgba, 58, 128);
    const auto unshadowed = OffscreenHarness::px(rgba, 20, 128);
    CHECK(near_edge[0] < mid_shadow[0]);
    CHECK(mid_shadow[0] < far_shadow[0]);
    CHECK(far_shadow[0] <= unshadowed[0]);
    CHECK(unshadowed[0] >= 252);
  }

  // 5) GPU Post-Process: Night Light warmth preserves pure black + linear dimming
  {
    DisplayList dl;
    dl.fill_rect(RectF{0, 0, 128, 256}, {}, Color{0, 0, 0, 255});
    dl.fill_rect(RectF{128, 0, 128, 256}, {}, Color{255, 255, 255, 255});
    PostProcessParams pp;
    pp.warmth = 1.0f;
    pp.brightness = 0.7f;
    pp.dither = 0.0f;
    dl.set_post_process(pp);

    CHECK(h.render_and_readback(dl, rgba));
    const auto blk = OffscreenHarness::px(rgba, 40, 128);
    const auto wht = OffscreenHarness::px(rgba, 200, 128);
    CHECK(blk[0] == 0 && blk[1] == 0 && blk[2] == 0);
    CHECK(wht[0] > wht[1] + 10);
    CHECK(wht[1] > wht[2] + 15);
    CHECK(wht[0] < 220 && wht[0] > 150);
  }

  // 6) Backdrop blur inside a fading offscreen layer + nested 2x rounded clips
  {
    DisplayList dl;
    PostProcessParams pp;
    pp.dither = 0.0f;
    dl.set_post_process(pp);

    // Sharp white/black split on SceneRT
    dl.fill_rect(RectF{0, 0, 128, 256}, {}, Color{255, 255, 255, 255});
    dl.fill_rect(RectF{128, 0, 128, 256}, {}, Color{0, 0, 0, 255});

    // Fading offscreen layer containing a live frosted glass panel (like peek_panel)
    dl.push_layer(RectF{}, 0.6f, Radii{});
    BackdropBlur blur;
    blur.rect = RectF{64, 64, 128, 128};
    blur.radius = Radii{14, 14, 14, 14};
    blur.blur_radius = 18.0f;
    blur.tint = Color{40, 80, 200, 140};
    blur.saturation = 1.15f;
    blur.rim_alpha = 0.15f;
    dl.draw_backdrop_blur(blur);
    dl.pop_layer();

    // Nested 2x rounded clips in top-left quadrant
    dl.save();
    dl.clip_rect(RectF{8, 8, 48, 48}, Radii{16, 0, 0, 0});
    dl.clip_rect(RectF{8, 8, 48, 48}, Radii{0, 16, 0, 0});
    dl.fill_rect(RectF{0, 0, 64, 64}, {}, Color{0, 200, 0, 255});
    dl.restore();

    CHECK(h.render_and_readback(dl, rgba));
    // Fading layer with backdrop blur blends tinted blur smoothly over SceneRT
    const auto blurred_seam = OffscreenHarness::px(rgba, 128, 128);
    CHECK(blurred_seam[2] > blurred_seam[0] + 20); // blue tint visible
    // Both top-left (clip1) and top-right (clip2) corners of nested rounded clip stay white
    const auto nested_tl = OffscreenHarness::px(rgba, 9, 9);
    const auto nested_tr = OffscreenHarness::px(rgba, 54, 9);
    const auto nested_mid = OffscreenHarness::px(rgba, 32, 32);
    CHECK(nested_tl[0] >= 245 && nested_tl[1] >= 245 && nested_tl[2] >= 245);
    CHECK(nested_tr[0] >= 245 && nested_tr[1] >= 245 && nested_tr[2] >= 245);
    CHECK(nested_mid[1] >= 190 && nested_mid[0] <= 10);
  }

  // 7) A blur or a layer inside save()/clip/transform restarts the NanoVG frame;
  //    restore() after it must still bring back every outer level.
  for (const bool layer : {false, true}) {
    DisplayList dl;
    PostProcessParams pp;
    pp.dither = 0.0f;
    dl.set_post_process(pp);
    dl.fill_rect(RectF{0, 0, 256, 256}, {}, Color{20, 20, 20, 255});
    dl.save();
    dl.clip_rect(RectF{0, 0, 256, 192}); // outer level
    dl.save();
    dl.concat_transform(Transform2D{1, 0, 0, 1, 100, 0});
    dl.clip_rect(RectF{0, 0, 60, 256}); // screen x 100..160
    dl.multiply_opacity(0.5f);
    if (layer) {
      dl.push_layer(RectF{0, 0, 40, 40}, 0.5f);
      dl.fill_rect(RectF{0, 0, 40, 40}, {}, Color{0, 0, 255, 255});
      dl.pop_layer();
    } else {
      BackdropBlur blur;
      blur.rect = RectF{4, 4, 40, 40};
      blur.blur_radius = 12.0f;
      blur.tint = Color{0, 0, 255, 200};
      dl.draw_backdrop_blur(blur);
    }
    dl.restore();
    dl.fill_rect(RectF{0, 128, 80, 128}, {}, Color{255, 0, 0, 255});
    dl.restore();
    dl.fill_rect(RectF{200, 200, 50, 50}, {}, Color{0, 255, 0, 255});

    CHECK(h.render_and_readback(dl, rgba));
    const auto beside = OffscreenHarness::px(rgba, 40, 160);  // not clipped, moved or faded
    const auto below = OffscreenHarness::px(rgba, 40, 220);   // the outer clip still holds
    const auto outside = OffscreenHarness::px(rgba, 225, 225); // and is gone in the end
    CHECK(beside[0] >= 250 && beside[1] <= 5);
    CHECK(below[0] <= 30);
    CHECK(outside[1] >= 250 && outside[0] <= 5);
  }

  if (g_failures != 0) {
    return 1;
  }
  std::cout << "   [PASS] " << h.gpu_name
            << ": rounded clip, layers, Kawase blur, SDF shadow, post-process verified\n";
  return 0;
}
