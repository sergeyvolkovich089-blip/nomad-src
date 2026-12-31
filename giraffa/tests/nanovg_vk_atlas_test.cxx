// Regression test for the shell's Vulkan crashes (vknvg_bindPipeline inside
// the NVIDIA driver): NanoVG creates a new font atlas texture in the middle of
// a frame (nvgText -> nvg__allocTextAtlas) and nvgEndFrame deletes the old
// atlas before the frame is submitted. Both used to break the frame:
// texture init reset the command buffer being recorded, and the deleted
// atlas was still referenced by the recorded draws.
//
// Renders offscreen (no window) with enough distinct glyphs to overflow the
// atlas several times, on a real GPU. Skips when no Vulkan device exists.
// GIRAFFA_NVG_LEGACY_UPLOAD=1 runs without the fix's upload buffer (to see
// the old failure).

#include <vulkan/vulkan.h>

#include <nanovg.h>
#include <nanovg_vk.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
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

std::uint32_t find_memory(VkPhysicalDevice gpu, std::uint32_t bits, VkMemoryPropertyFlags want) {
  VkPhysicalDeviceMemoryProperties mp{};
  vkGetPhysicalDeviceMemoryProperties(gpu, &mp);
  for (std::uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
    if ((bits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & want) == want) return i;
  }
  return UINT32_MAX;
}

struct Image {
  VkImage image = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  VkImageView view = VK_NULL_HANDLE;
};

bool make_image(VkPhysicalDevice gpu, VkDevice dev, VkFormat fmt, VkImageUsageFlags usage,
                VkImageAspectFlags aspect, std::uint32_t w, std::uint32_t h, Image &out) {
  VkImageCreateInfo ci{};
  ci.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
  ci.imageType = VK_IMAGE_TYPE_2D;
  ci.format = fmt;
  ci.extent = {w, h, 1};
  ci.mipLevels = 1;
  ci.arrayLayers = 1;
  ci.samples = VK_SAMPLE_COUNT_1_BIT;
  ci.tiling = VK_IMAGE_TILING_OPTIMAL;
  ci.usage = usage;
  if (vkCreateImage(dev, &ci, nullptr, &out.image) != VK_SUCCESS) return false;
  VkMemoryRequirements req{};
  vkGetImageMemoryRequirements(dev, out.image, &req);
  VkMemoryAllocateInfo mai{};
  mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
  mai.allocationSize = req.size;
  mai.memoryTypeIndex = find_memory(gpu, req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mai.memoryTypeIndex == UINT32_MAX ||
      vkAllocateMemory(dev, &mai, nullptr, &out.mem) != VK_SUCCESS ||
      vkBindImageMemory(dev, out.image, out.mem, 0) != VK_SUCCESS) {
    return false;
  }
  VkImageViewCreateInfo iv{};
  iv.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
  iv.image = out.image;
  iv.viewType = VK_IMAGE_VIEW_TYPE_2D;
  iv.format = fmt;
  iv.subresourceRange.aspectMask = aspect;
  iv.subresourceRange.levelCount = 1;
  iv.subresourceRange.layerCount = 1;
  return vkCreateImageView(dev, &iv, nullptr, &out.view) == VK_SUCCESS;
}

} // namespace

int main() {
  std::cout << "NanoVG Vulkan: font atlas growth and deletion inside a frame...\n";
  VkApplicationInfo app{};
  app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
  app.apiVersion = VK_API_VERSION_1_1;
  VkInstanceCreateInfo ici{};
  ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
  ici.pApplicationInfo = &app;
  VkInstance instance = VK_NULL_HANDLE;
  if (vkCreateInstance(&ici, nullptr, &instance) != VK_SUCCESS) {
    std::cout << "   [SKIP] no Vulkan instance\n";
    return 0;
  }
  std::uint32_t ngpu = 0;
  vkEnumeratePhysicalDevices(instance, &ngpu, nullptr);
  std::vector<VkPhysicalDevice> gpus(ngpu);
  vkEnumeratePhysicalDevices(instance, &ngpu, gpus.data());
  VkPhysicalDevice gpu = VK_NULL_HANDLE;
  std::uint32_t family = 0;
  for (auto g : gpus) {
    std::uint32_t nq = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(g, &nq, nullptr);
    std::vector<VkQueueFamilyProperties> qs(nq);
    vkGetPhysicalDeviceQueueFamilyProperties(g, &nq, qs.data());
    for (std::uint32_t i = 0; i < nq && gpu == VK_NULL_HANDLE; ++i) {
      if (qs[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) {
        gpu = g;
        family = i;
      }
    }
  }
  if (gpu == VK_NULL_HANDLE) {
    std::cout << "   [SKIP] no Vulkan GPU with a graphics queue\n";
    vkDestroyInstance(instance, nullptr);
    return 0;
  }
  VkPhysicalDeviceProperties props{};
  vkGetPhysicalDeviceProperties(gpu, &props);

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
  VkDevice dev = VK_NULL_HANDLE;
  if (vkCreateDevice(gpu, &dci, nullptr, &dev) != VK_SUCCESS) {
    std::cout << "   [SKIP] cannot create a Vulkan device\n";
    return 0;
  }
  VkQueue queue = VK_NULL_HANDLE;
  vkGetDeviceQueue(dev, family, 0, &queue);

  constexpr std::uint32_t W = 512, H = 512;
  const VkFormat color_fmt = VK_FORMAT_R8G8B8A8_UNORM;
  VkFormat depth_fmt = VK_FORMAT_D24_UNORM_S8_UINT;
  {
    VkFormatProperties fp{};
    vkGetPhysicalDeviceFormatProperties(gpu, depth_fmt, &fp);
    if (!(fp.optimalTilingFeatures & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT)) {
      depth_fmt = VK_FORMAT_D32_SFLOAT_S8_UINT;
    }
  }
  Image color, depth;
  CHECK(make_image(gpu, dev, color_fmt, VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
                   VK_IMAGE_ASPECT_COLOR_BIT, W, H, color));
  CHECK(make_image(gpu, dev, depth_fmt, VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT,
                   VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT, W, H, depth));

  std::array<VkAttachmentDescription, 2> att{};
  att[0].format = color_fmt;
  att[0].samples = VK_SAMPLE_COUNT_1_BIT;
  att[0].loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
  att[0].storeOp = VK_ATTACHMENT_STORE_OP_STORE;
  att[0].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
  att[0].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
  att[0].finalLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
  att[1].format = depth_fmt;
  att[1].samples = VK_SAMPLE_COUNT_1_BIT;
  att[1].loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
  att[1].storeOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
  att[1].stencilLoadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
  att[1].stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
  att[1].finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
  VkAttachmentReference cref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
  VkAttachmentReference dref{1, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL};
  VkSubpassDescription sub{};
  sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
  sub.colorAttachmentCount = 1;
  sub.pColorAttachments = &cref;
  sub.pDepthStencilAttachment = &dref;
  VkRenderPassCreateInfo rpci{};
  rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
  rpci.attachmentCount = 2;
  rpci.pAttachments = att.data();
  rpci.subpassCount = 1;
  rpci.pSubpasses = &sub;
  VkRenderPass rp = VK_NULL_HANDLE;
  CHECK(vkCreateRenderPass(dev, &rpci, nullptr, &rp) == VK_SUCCESS);
  std::array<VkImageView, 2> views{color.view, depth.view};
  VkFramebufferCreateInfo fbci{};
  fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
  fbci.renderPass = rp;
  fbci.attachmentCount = 2;
  fbci.pAttachments = views.data();
  fbci.width = W;
  fbci.height = H;
  fbci.layers = 1;
  VkFramebuffer fb = VK_NULL_HANDLE;
  CHECK(vkCreateFramebuffer(dev, &fbci, nullptr, &fb) == VK_SUCCESS);

  VkCommandPoolCreateInfo cpci{};
  cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
  cpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
  cpci.queueFamilyIndex = family;
  VkCommandPool pool = VK_NULL_HANDLE;
  CHECK(vkCreateCommandPool(dev, &cpci, nullptr, &pool) == VK_SUCCESS);
  std::array<VkCommandBuffer, 2> cmds{};
  VkCommandBufferAllocateInfo cbai{};
  cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
  cbai.commandPool = pool;
  cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
  cbai.commandBufferCount = 2;
  CHECK(vkAllocateCommandBuffers(dev, &cbai, cmds.data()) == VK_SUCCESS);
  VkFenceCreateInfo fci{};
  fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
  VkFence fence = VK_NULL_HANDLE;
  CHECK(vkCreateFence(dev, &fci, nullptr, &fence) == VK_SUCCESS);

  const bool legacy = std::getenv("GIRAFFA_NVG_LEGACY_UPLOAD") != nullptr;
  std::uint32_t frame = 0;
  VKNVGCreateInfo nci{};
  nci.gpu = gpu;
  nci.device = dev;
  nci.renderpass = rp;
  nci.cmdBuffer = &cmds[0];
  nci.swapchainImageCount = 1;
  nci.currentFrame = &frame;
  nci.uploadCmdBuffer = legacy ? VK_NULL_HANDLE : cmds[1];
  NVGcontext *vg = nvgCreateVk(nci, NVG_ANTIALIAS | NVG_STENCIL_STROKES, queue);
  CHECK(vg != nullptr);
  const int font = nvgCreateFont(vg, "sans", GIRAFFA_TEST_FONT_PATH);
  CHECK(font >= 0);
  if (vg == nullptr || font < 0) return 1;

  // Many sizes x many characters: overflows the 512px atlas several times
  // within one frame (each overflow = new texture mid-frame, old one
  // deleted at nvgEndFrame).
  std::string text;
  for (char c = '!'; c <= '~'; ++c) text.push_back(c);
  text += "\xD0\x90\xD0\x91\xD0\x92\xD0\x93\xD0\x94\xD0\x95\xD0\x96\xD0\x97\xD0\x98\xD0\x99"
          "\xD0\xB0\xD0\xB1\xD0\xB2\xD0\xB3\xD0\xB4\xD0\xB5\xD0\xB6\xD0\xB7\xD0\xB8\xD0\xB9";
  bool all_ok = true;
  for (int f = 0; f < 4 && all_ok; ++f) {
    VkCommandBuffer cmd = cmds[0];
    vkResetCommandBuffer(cmd, 0);
    VkCommandBufferBeginInfo bi{};
    bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    all_ok = all_ok && vkBeginCommandBuffer(cmd, &bi) == VK_SUCCESS;
    std::array<VkClearValue, 2> clears{};
    clears[1].depthStencil = {1.0f, 0};
    VkRenderPassBeginInfo rpbi{};
    rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
    rpbi.renderPass = rp;
    rpbi.framebuffer = fb;
    rpbi.renderArea.extent = {W, H};
    rpbi.clearValueCount = 2;
    rpbi.pClearValues = clears.data();
    vkCmdBeginRenderPass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
    VkViewport vp{0, 0, static_cast<float>(W), static_cast<float>(H), 0, 1};
    vkCmdSetViewport(cmd, 0, 1, &vp);
    VkRect2D sc{{0, 0}, {W, H}};
    vkCmdSetScissor(cmd, 0, 1, &sc);

    nvgBeginFrame(vg, W, H, 1.0f);
    nvgBeginPath(vg);
    nvgRect(vg, 10, 10, 100, 40); // a draw recorded before the atlas grows
    nvgFillColor(vg, nvgRGBA(40, 120, 200, 255));
    nvgFill(vg);
    nvgFontFaceId(vg, font);
    nvgFillColor(vg, nvgRGBA(255, 255, 255, 255));
    for (int size = 9 + f; size < 160; size += 3) {
      nvgFontSize(vg, static_cast<float>(size));
      nvgText(vg, 4, static_cast<float>(size % H), text.c_str(), nullptr);
    }
    nvgEndFrame(vg);

    vkCmdEndRenderPass(cmd);
    const VkResult end = vkEndCommandBuffer(cmd);
    all_ok = all_ok && end == VK_SUCCESS;
    VkSubmitInfo si{};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    vkResetFences(dev, 1, &fence);
    all_ok = all_ok && vkQueueSubmit(queue, 1, &si, fence) == VK_SUCCESS;
    all_ok = all_ok && vkWaitForFences(dev, 1, &fence, VK_TRUE, 5'000'000'000ULL) == VK_SUCCESS;
  }

  // Regression: after font atlas growth frees texture slot 1 (or an app image
  // reusing slot 1 is deleted by sweep_unused_images), a subsequent frame that
  // draws solid shapes (call->image == 0) must not bind a zeroed VK_NULL_HANDLE
  // imageView/sampler into vkUpdateDescriptorSets.
  {
    NVGcontext *vg2 = nvgCreateVk(nci, NVG_ANTIALIAS | NVG_STENCIL_STROKES, queue);
    CHECK(vg2 != nullptr);
    if (vg2 != nullptr) {
      // Slot 1 is the initial font atlas; delete it (as happens on first atlas
      // overflow or when an app texture that reused slot 1 is swept).
      nvgDeleteImage(vg2, 1);
      for (int extra = 0; extra < 2 && all_ok; ++extra) {
        VkCommandBuffer cmd = cmds[0];
        vkResetCommandBuffer(cmd, 0);
        VkCommandBufferBeginInfo bi{};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        all_ok = all_ok && vkBeginCommandBuffer(cmd, &bi) == VK_SUCCESS;
        std::array<VkClearValue, 2> clears{};
        clears[1].depthStencil = {1.0f, 0};
        VkRenderPassBeginInfo rpbi{};
        rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
        rpbi.renderPass = rp;
        rpbi.framebuffer = fb;
        rpbi.renderArea.extent = {W, H};
        rpbi.clearValueCount = 2;
        rpbi.pClearValues = clears.data();
        vkCmdBeginRenderPass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
        VkViewport vp{0, 0, static_cast<float>(W), static_cast<float>(H), 0, 1};
        vkCmdSetViewport(cmd, 0, 1, &vp);
        VkRect2D sc{{0, 0}, {W, H}};
        vkCmdSetScissor(cmd, 0, 1, &sc);

        nvgBeginFrame(vg2, W, H, 1.0f);
        nvgBeginPath(vg2);
        nvgRect(vg2, 20, 20, 200, 120);
        nvgFillColor(vg2, nvgRGBA(80, 160, 220, 255));
        nvgFill(vg2);
        nvgEndFrame(vg2);

        vkCmdEndRenderPass(cmd);
        all_ok = all_ok && vkEndCommandBuffer(cmd) == VK_SUCCESS;
        VkSubmitInfo si{};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmd;
        vkResetFences(dev, 1, &fence);
        all_ok = all_ok && vkQueueSubmit(queue, 1, &si, fence) == VK_SUCCESS;
        all_ok = all_ok && vkWaitForFences(dev, 1, &fence, VK_TRUE, 5'000'000'000ULL) == VK_SUCCESS;
      }
      vkDeviceWaitIdle(dev);
      nvgDeleteVk(vg2);
    }
  }
  CHECK(all_ok);
  vkDeviceWaitIdle(dev);
  nvgDeleteVk(vg);
  vkDestroyFence(dev, fence, nullptr);
  vkDestroyCommandPool(dev, pool, nullptr);
  vkDestroyFramebuffer(dev, fb, nullptr);
  vkDestroyRenderPass(dev, rp, nullptr);
  for (Image *img : {&color, &depth}) {
    vkDestroyImageView(dev, img->view, nullptr);
    vkDestroyImage(dev, img->image, nullptr);
    vkFreeMemory(dev, img->mem, nullptr);
  }
  vkDestroyDevice(dev, nullptr);
  vkDestroyInstance(instance, nullptr);
  if (g_failures != 0) return 1;
  std::cout << "   [PASS] " << props.deviceName << ": frames recorded, submitted and completed\n";
  return 0;
}
