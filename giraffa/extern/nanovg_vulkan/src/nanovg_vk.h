#pragma once

#include <string.h>
#include "nanovg.h"

enum NVGcreateFlags {
  // Flag indicating if geometry based anti-aliasing is used (may not be needed when using MSAA).
  NVG_ANTIALIAS = 1 << 0,
  // Flag indicating if strokes should be drawn using stencil buffer. The rendering will be a little
  // slower, but path overlaps (i.e. self-intersecting or sharp turns) will be drawn just once.
  NVG_STENCIL_STROKES = 1 << 1,
  // Flag indicating that additional debug checks are done.
  NVG_DEBUG = 1 << 2,
};

typedef struct VKNVGCreateInfo {
  VkPhysicalDevice gpu;
  VkDevice device;
  VkRenderPass renderpass;
  VkCommandBuffer *cmdBuffer;
  uint32_t swapchainImageCount;
  uint32_t *currentFrame;

  const VkAllocationCallbacks *allocator; //Allocator for vulkan. can be null

  // Giraffa: a command buffer used only for texture layout transitions.
  // Texture creation can happen in the middle of a frame (nvgText grows the
  // font atlas); doing it on cmdBuffer[currentFrame] would reset the frame
  // being recorded. Null keeps the old behaviour.
  VkCommandBuffer uploadCmdBuffer;
} VKNVGCreateInfo;
typedef struct VKNVGRoundedClip {
  float xform[6];
  float x, y, w, h;
  float radii[4]; // top_left, top_right, bottom_right, bottom_left
} VKNVGRoundedClip;

enum VKNVGShadowMode {
  VKNVG_SHADOW_NONE = 0,
  VKNVG_SHADOW_EXTERIOR = 1,
  VKNVG_SHADOW_INSET = 2,
};

#ifdef __cplusplus
extern "C" {
#endif
NVGcontext *nvgCreateVk(VKNVGCreateInfo createInfo, int flags, VkQueue queue);
void nvgDeleteVk(NVGcontext *ctx);
void vknvgBeginHostFrame(NVGcontext *ctx);
void vknvgEndHostFrame(NVGcontext *ctx);
void vknvgSetRoundedClip(NVGcontext *ctx, int count, const VKNVGRoundedClip *clips);
void vknvgSetShadowMode(NVGcontext *ctx, int mode, const float radii[4]);

#ifdef __cplusplus
}
#endif

#ifdef NANOVG_VULKAN_IMPLEMENTATION

// optional define to switch to VK_PRIMITIVE_TOPOLOGY_TRIANGLE_FAN
// by default used VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST
//#define USE_TOPOLOGY_TRIANGLE_FAN

#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>

#if !defined(__cplusplus) || defined(NANOVG_VK_NO_nullptrPTR)
#define nullptr NULL
#endif

#define NVGVK_CHECK_RESULT(f)    \
  {                              \
    VkResult res = (f);          \
    if (res != VK_SUCCESS) {     \
      assert(res == VK_SUCCESS); \
    }                            \
  }

enum VKNVGshaderType {
  NSVG_SHADER_FILLGRAD,
  NSVG_SHADER_FILLIMG,
  NSVG_SHADER_SIMPLE,
  NSVG_SHADER_IMG,
  NSVG_SHADER_SDF_SHADOW,
  NSVG_SHADER_SDF_INSET_SHADOW,
};

typedef struct VKNVGtexture {
  VkSampler sampler;

  VkImage image;
  VkImageLayout imageLayout;
  VkImageView view;

  VkDeviceMemory mem;
  int32_t width, height;
  int type; //enum NVGtexture
  int flags;
} VKNVGtexture;

enum VKNVGcallType {
  VKNVG_NONE = 0,
  VKNVG_FILL,
  VKNVG_CONVEXFILL,
  VKNVG_STROKE,
  VKNVG_TRIANGLES,
};

typedef struct VKNVGcall {
  int type;
  int image;
  int pathOffset;
  int pathCount;
  int triangleOffset;
  int triangleCount;
  int uniformOffset;
  NVGcompositeOperationState compositOperation;
} VKNVGcall;

typedef struct VKNVGpath {
  int fillOffset;
  int fillCount;
  int strokeOffset;
  int strokeCount;
} VKNVGpath;

typedef struct VKNVGfragUniforms {
  float scissorMat[12]; // matrices are actually 3 vec4s
  float paintMat[12];
  struct NVGcolor innerCol;
  struct NVGcolor outerCol;
  float scissorExt[2];
  float scissorScale[2];
  float extent[2];
  float radius;
  float feather;
  float strokeMult;
  float strokeThr;
  int texType;
  int type;
  // Giraffa Phase 1 extensions (offset 176, 16-byte std140 aligned)
  float clip1Mat[12];
  float clip2Mat[12];
  float clip1Radii[4];
  float clip2Radii[4];
  float clip1Ext[2];
  float clip1Scale[2];
  float clip2Ext[2];
  float clip2Scale[2];
  float shadowRadii[4];
} VKNVGfragUniforms;

typedef struct VKNVGBuffer {
  VkBuffer buffer;
  VkDeviceMemory mem;
  VkDeviceSize size;
  void* mapped;
  bool initialised;
} VKNVGBuffer;

enum StencilSetting {
  VKNVG_STENCIL_STROKE_UNDEFINED = 0,
  VKNVG_STENCIL_STROKE_FILL = 1,
  VKNVG_STENCIL_STROKE_DRAW_AA,
  VKNVG_STENCIL_STROKE_CLEAR,
};
typedef struct VKNVGCreatePipelineKey {
  int stencilStroke;
  bool stencilFill;
  bool stencilTest;
  bool edgeAA;
  bool edgeAAShader;
  VkPrimitiveTopology topology;
  NVGcompositeOperationState compositOperation;
} VKNVGCreatePipelineKey;

typedef struct VKNVGPipeline {
  VKNVGCreatePipelineKey create_key;
  VkPipeline pipeline;
} VKNVGPipeline;

typedef struct VKNVGDepthSimplePipeline {
  VkPipeline pipeline;
  VkDescriptorSetLayout descLayout;
  VkPipelineLayout pipelineLayout;
} VKNVGDepthSimplePipeline;

typedef struct VKNVGcontext {
  VKNVGCreateInfo createInfo;

  VkPhysicalDeviceProperties gpuProperties;
  VkPhysicalDeviceMemoryProperties memoryProperties;

  int fragSize;
  int flags;

  //own resources
  VKNVGtexture *textures;
  int ntextures;
  int ctextures;

  // Immortal 1x1 fallback texture bound when call->image == 0 (or if an
  // image handle is stale), so deleting texture slot 1 (font atlas growth or
  // sweep_unused_images) never passes VK_NULL_HANDLE to vkUpdateDescriptorSets.
  VKNVGtexture dummyTexture;

  // Giraffa: textures deleted while the current frame may still use them
  // (nvgEndFrame drops old font atlases after recording, before submit).
  // Destroyed at the next nvgBeginFrame, after the caller waited for the
  // previous frame's fence.
  VKNVGtexture *deferred;
  int ndeferred;
  int cdeferred;

  // Giraffa Phase 1: deferred buffer/pool retirement for multi-pass host frames
  VKNVGBuffer *deferredBuffers;
  int ndeferredBuffers;
  int cdeferredBuffers;
  VkDescriptorPool *deferredDescPools;
  int ndeferredDescPools;
  int cdeferredDescPools;

  int inHostFrame;
  uint32_t frameVertBase;
  uint32_t frameUniformBase;
  uint32_t frameCallBase;
  uint32_t batchVertBase;
  uint32_t batchUniformBaseBytes;

  // Giraffa Phase 1: analytical rounded clip + SDF box shadow state
  VKNVGRoundedClip roundedClips[2];
  int nRoundedClips;
  int shadowMode;
  float shadowRadii[4];

  VkDescriptorSetLayout descLayout;
  VkPipelineLayout pipelineLayout;

  VKNVGPipeline *pipelines;
  int cpipelines;
  int npipelines;

  float view[2];

  // Per frame buffers
  VKNVGcall *calls;
  int ccalls;
  uint32_t ncalls;
  VKNVGpath *paths;
  int cpaths;
  int npaths;
  struct NVGvertex *verts;
  int cverts;
  int nverts;

  VkDescriptorPool descPool;
  VkDescriptorSet *uniformDescriptorSet1;
  VkDescriptorSet *uniformDescriptorSet2;

  uint32_t cdescPool;

  unsigned char *uniforms;
  int cuniforms;
  int nuniforms;
  VKNVGBuffer *vertexBuffer;
  VKNVGBuffer *vertUniformBuffer;
  VKNVGBuffer *fragUniformBuffer;
  VKNVGPipeline *currentPipeline;

  VkShaderModule fillFragShader;
  VkShaderModule fillFragShaderAA;
  VkShaderModule fillVertShader;
  VkQueue queue;
} VKNVGcontext;

static int vknvg_maxi(int a, int b) { return a > b ? a : b; }

static void vknvg_xformToMat3x4(float *m3, float *t) {
  m3[0] = t[0];
  m3[1] = t[1];
  m3[2] = 0.0f;
  m3[3] = 0.0f;
  m3[4] = t[2];
  m3[5] = t[3];
  m3[6] = 0.0f;
  m3[7] = 0.0f;
  m3[8] = t[4];
  m3[9] = t[5];
  m3[10] = 1.0f;
  m3[11] = 0.0f;
}

static NVGcolor vknvg_premulColor(NVGcolor c) {
  c.r *= c.a;
  c.g *= c.a;
  c.b *= c.a;
  return c;
}

static VKNVGtexture *vknvg_findTexture(VKNVGcontext *vk, int id) {
  if (id > vk->ntextures || id <= 0) {
    return nullptr;
  }
  VKNVGtexture *tex = vk->textures + id - 1;
  if (tex->image == VK_NULL_HANDLE || tex->view == VK_NULL_HANDLE ||
      tex->sampler == VK_NULL_HANDLE) {
    return nullptr;
  }
  return tex;
}
static VKNVGtexture *vknvg_allocTexture(VKNVGcontext *vk) {
  VKNVGtexture *tex = nullptr;
  int i;

  for (i = 0; i < vk->ntextures; i++) {
    if (vk->textures[i].image == VK_NULL_HANDLE) {
      tex = &vk->textures[i];
      break;
    }
  }
  if (tex == nullptr) {
    if (vk->ntextures + 1 > vk->ctextures) {
      VKNVGtexture *textures;
      int ctextures = vknvg_maxi(vk->ntextures + 1, 4) + vk->ctextures / 2; // 1.5x Overallocate
      textures = (VKNVGtexture *)realloc(vk->textures, sizeof(VKNVGtexture) * ctextures);
      if (textures == nullptr) {
        return nullptr;
      }
      vk->textures = textures;
      vk->ctextures = ctextures;
    }
    tex = &vk->textures[vk->ntextures++];
  }
  memset(tex, 0, sizeof(*tex));
  return tex;
}
static int vknvg_textureId(VKNVGcontext *vk, VKNVGtexture *tex) {
  ptrdiff_t id = tex - vk->textures;
  if (id < 0 || id > vk->ntextures) {
    return 0;
  }
  return (int)id + 1;
}
static int vknvg_deleteTexture(VKNVGcontext *vk, VKNVGtexture *tex) {
  VkDevice device = vk->createInfo.device;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;
  if (tex) {
    if (tex->view != VK_NULL_HANDLE) {
      vkDestroyImageView(device, tex->view, allocator);
      tex->view = VK_NULL_HANDLE;
    }
    if (tex->sampler != VK_NULL_HANDLE) {
      vkDestroySampler(device, tex->sampler, allocator);
      tex->sampler = VK_NULL_HANDLE;
    }
    if (tex->image != VK_NULL_HANDLE) {
      vkDestroyImage(device, tex->image, allocator);
      tex->image = VK_NULL_HANDLE;
    }
    if (tex->mem != VK_NULL_HANDLE) {
      vkFreeMemory(device, tex->mem, allocator);
      tex->mem = VK_NULL_HANDLE;
    }
    return 1;
  }
  return 0;
}

static VKNVGPipeline *vknvg_allocPipeline(VKNVGcontext *vk) {
  VKNVGPipeline *ret = nullptr;
  if (vk->npipelines + 1 > vk->cpipelines) {
    VKNVGPipeline *pipelines;
    int cpipelines = vknvg_maxi(vk->npipelines + 1, 128) + vk->cpipelines / 2; // 1.5x Overallocate
    pipelines = (VKNVGPipeline *)realloc(vk->pipelines, sizeof(VKNVGPipeline) * cpipelines);
    if (pipelines == nullptr)
      return nullptr;
    vk->pipelines = pipelines;
    vk->cpipelines = cpipelines;
  }
  ret = &vk->pipelines[vk->npipelines++];
  memset(ret, 0, sizeof(VKNVGPipeline));
  return ret;
}
static int vknvg_compareCreatePipelineKey(const VKNVGCreatePipelineKey *a, const VKNVGCreatePipelineKey *b) {
  if (a->topology != b->topology) {
    return a->topology - b->topology;
  }
  if (a->stencilFill != b->stencilFill) {
    return a->stencilFill - b->stencilFill;
  }
  if (a->stencilStroke != b->stencilStroke) {
    return a->stencilStroke - b->stencilStroke;
  }

  if (a->stencilTest != b->stencilTest) {
    return a->stencilTest - b->stencilTest;
  }
  if (a->edgeAA != b->edgeAA) {
    return a->edgeAA - b->edgeAA;
  }
  if (a->edgeAAShader != b->edgeAAShader) {
    return a->edgeAAShader - b->edgeAAShader;
  }

  if (a->compositOperation.srcRGB != b->compositOperation.srcRGB) {
    return a->compositOperation.srcRGB - b->compositOperation.srcRGB;
  }
  if (a->compositOperation.srcAlpha != b->compositOperation.srcAlpha) {
    return a->compositOperation.srcAlpha - b->compositOperation.srcAlpha;
  }
  if (a->compositOperation.dstRGB != b->compositOperation.dstRGB) {
    return a->compositOperation.dstRGB - b->compositOperation.dstRGB;
  }
  if (a->compositOperation.dstAlpha != b->compositOperation.dstAlpha) {
    return a->compositOperation.dstAlpha - b->compositOperation.dstAlpha;
  }
  return 0;
}

static VKNVGPipeline *vknvg_findPipeline(VKNVGcontext *vk, VKNVGCreatePipelineKey *pipelinekey) {
  VKNVGPipeline *pipeline = nullptr;
  for (int i = 0; i < vk->npipelines; i++) {
    if (vknvg_compareCreatePipelineKey(&vk->pipelines[i].create_key, pipelinekey) == 0) {
      pipeline = &vk->pipelines[i];
      break;
    }
  }
  return pipeline;
}

static VkResult vknvg_memory_type_from_properties(VkPhysicalDeviceMemoryProperties memoryProperties, uint32_t typeBits, VkFlags requirements_mask, uint32_t *typeIndex) {
  // Search memtypes to find first index with those properties
  for (uint32_t i = 0; i < memoryProperties.memoryTypeCount; i++) {
    if ((typeBits & 1) == 1) {
      // Type is available, does it match user properties?
      if ((memoryProperties.memoryTypes[i].propertyFlags & requirements_mask) == requirements_mask) {
        *typeIndex = i;
        return VK_SUCCESS;
      }
    }
    typeBits >>= 1;
  }
  // No memory types matched, return failure
  return VK_ERROR_FORMAT_NOT_SUPPORTED;
}

static int vknvg_convertPaint(VKNVGcontext *vk, VKNVGfragUniforms *frag, NVGpaint *paint,
                              NVGscissor *scissor, float width, float fringe, float strokeThr) {
  VKNVGtexture *tex = nullptr;
  float invxform[6];

  memset(frag, 0, sizeof(*frag));

  frag->innerCol = vknvg_premulColor(paint->innerColor);
  frag->outerCol = vknvg_premulColor(paint->outerColor);

  if (scissor->extent[0] < -0.5f || scissor->extent[1] < -0.5f) {
    memset(frag->scissorMat, 0, sizeof(frag->scissorMat));
    frag->scissorExt[0] = 1.0f;
    frag->scissorExt[1] = 1.0f;
    frag->scissorScale[0] = 1.0f;
    frag->scissorScale[1] = 1.0f;
  } else {
    nvgTransformInverse(invxform, scissor->xform);
    vknvg_xformToMat3x4(frag->scissorMat, invxform);
    frag->scissorExt[0] = scissor->extent[0];
    frag->scissorExt[1] = scissor->extent[1];
    frag->scissorScale[0] = sqrtf(scissor->xform[0] * scissor->xform[0] + scissor->xform[2] * scissor->xform[2]) / fringe;
    frag->scissorScale[1] = sqrtf(scissor->xform[1] * scissor->xform[1] + scissor->xform[3] * scissor->xform[3]) / fringe;
  }

  memcpy(frag->extent, paint->extent, sizeof(frag->extent));
  frag->strokeMult = (width * 0.5f + fringe * 0.5f) / fringe;
  frag->strokeThr = strokeThr;

  if (paint->image != 0) {
    tex = vknvg_findTexture(vk, paint->image);
    if (tex == nullptr)
      return 0;
    if ((tex->flags & NVG_IMAGE_FLIPY) != 0) {
      float m1[6], m2[6];
      nvgTransformTranslate(m1, 0.0f, frag->extent[1] * 0.5f);
      nvgTransformMultiply(m1, paint->xform);
      nvgTransformScale(m2, 1.0f, -1.0f);
      nvgTransformMultiply(m2, m1);
      nvgTransformTranslate(m1, 0.0f, -frag->extent[1] * 0.5f);
      nvgTransformMultiply(m1, m2);
      nvgTransformInverse(invxform, m1);
    } else {
      nvgTransformInverse(invxform, paint->xform);
    }
    frag->type = NSVG_SHADER_FILLIMG;

    if (tex->type == NVG_TEXTURE_RGBA)
      frag->texType = (tex->flags & NVG_IMAGE_PREMULTIPLIED) ? 0 : 1;
    else
      frag->texType = 2;
    //    printf("frag->texType = %d\n", frag->texType);
  } else {
    frag->type = NSVG_SHADER_FILLGRAD;
    frag->radius = paint->radius;
    frag->feather = paint->feather;
    nvgTransformInverse(invxform, paint->xform);
  }

  vknvg_xformToMat3x4(frag->paintMat, invxform);

  // Giraffa Phase 1: analytical rounded-rect clips (up to 2 nested)
  frag->clip1Ext[0] = -1.0f;
  frag->clip1Ext[1] = -1.0f;
  frag->clip2Ext[0] = -1.0f;
  frag->clip2Ext[1] = -1.0f;
  if (vk->nRoundedClips > 0) {
    float cm[6], cinv[6];
    const float safeFringe = (fringe > 1e-4f) ? fringe : 1.0f;
    for (int ci = 0; ci < vk->nRoundedClips && ci < 2; ++ci) {
      const VKNVGRoundedClip *rc = &vk->roundedClips[ci];
      if (rc->w <= 0.0f || rc->h <= 0.0f) {
        continue;
      }
      nvgTransformIdentity(cm);
      cm[4] = rc->x + rc->w * 0.5f;
      cm[5] = rc->y + rc->h * 0.5f;
      nvgTransformMultiply(cm, rc->xform);
      nvgTransformInverse(cinv, cm);
      float *dstMat = (ci == 0) ? frag->clip1Mat : frag->clip2Mat;
      float *dstExt = (ci == 0) ? frag->clip1Ext : frag->clip2Ext;
      float *dstScale = (ci == 0) ? frag->clip1Scale : frag->clip2Scale;
      float *dstRadii = (ci == 0) ? frag->clip1Radii : frag->clip2Radii;
      vknvg_xformToMat3x4(dstMat, cinv);
      dstExt[0] = rc->w * 0.5f;
      dstExt[1] = rc->h * 0.5f;
      dstScale[0] = sqrtf(cm[0] * cm[0] + cm[2] * cm[2]) / safeFringe;
      dstScale[1] = sqrtf(cm[1] * cm[1] + cm[3] * cm[3]) / safeFringe;
      memcpy(dstRadii, rc->radii, sizeof(float) * 4);
    }
  }

  // Giraffa Phase 1: analytical Gaussian 4-corner SDF box shadow
  if (vk->shadowMode != VKNVG_SHADOW_NONE && paint->image == 0) {
    frag->type = (vk->shadowMode == VKNVG_SHADOW_INSET)
                     ? NSVG_SHADER_SDF_INSET_SHADOW
                     : NSVG_SHADER_SDF_SHADOW;
    memcpy(frag->shadowRadii, vk->shadowRadii, sizeof(float) * 4);
  }

  return 1;
}

static VKNVGBuffer vknvg_createBufferWithCapacity(VkDevice device, VkPhysicalDeviceMemoryProperties memoryProperties, const VkAllocationCallbacks *allocator, VkBufferUsageFlags usage, VkFlags memory_type, uint32_t capacity) {
  const VkBufferCreateInfo buf_createInfo = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, nullptr, 0, capacity, usage};

  VkBuffer buffer;
  NVGVK_CHECK_RESULT(vkCreateBuffer(device, &buf_createInfo, allocator, &buffer));
#ifdef __cplusplus
  VkMemoryRequirements mem_reqs = {};
#else
  VkMemoryRequirements mem_reqs = {0};
#endif
  vkGetBufferMemoryRequirements(device, buffer, &mem_reqs);

  uint32_t memoryTypeIndex;
  VkResult res = vknvg_memory_type_from_properties(memoryProperties, mem_reqs.memoryTypeBits, memory_type, &memoryTypeIndex);
  assert(res == VK_SUCCESS);
  VkMemoryAllocateInfo mem_alloc = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, nullptr, mem_reqs.size, memoryTypeIndex};

  VkDeviceMemory mem;
  NVGVK_CHECK_RESULT(vkAllocateMemory(device, &mem_alloc, nullptr, &mem));

  void *mapped;
  NVGVK_CHECK_RESULT(vkMapMemory(device, mem, 0, mem_alloc.allocationSize, 0, &mapped));
  NVGVK_CHECK_RESULT(vkBindBufferMemory(device, buffer, mem, 0));
  VKNVGBuffer buf = {buffer, mem, mem_alloc.allocationSize, mapped, true};
  return buf;
}

static VKNVGBuffer vknvg_createBuffer(VkDevice device, VkPhysicalDeviceMemoryProperties memoryProperties, const VkAllocationCallbacks *allocator, VkBufferUsageFlags usage, VkFlags memory_type, void *data, uint32_t size) {
  VKNVGBuffer buf = vknvg_createBufferWithCapacity(device, memoryProperties, allocator, usage, memory_type, size);
  if (data != nullptr && size > 0) {
    memcpy(buf.mapped, data, size);
  }
  return buf;
}

static void vknvg_destroyBuffer(VkDevice device, const VkAllocationCallbacks *allocator, VKNVGBuffer *buffer) {
  if (buffer->initialised) {
    vkUnmapMemory(device, buffer->mem);
  }
  if (buffer->buffer != VK_NULL_HANDLE) {
    vkDestroyBuffer(device, buffer->buffer, allocator);
  }
  if (buffer->mem != VK_NULL_HANDLE) {
    vkFreeMemory(device, buffer->mem, allocator);
  }
  memset(buffer, 0, sizeof(*buffer));
}

static void vknvg_deferBuffer(VKNVGcontext *vk, VKNVGBuffer buf) {
  if (!buf.initialised) {
    return;
  }
  if (vk->ndeferredBuffers + 1 > vk->cdeferredBuffers) {
    int cap = vknvg_maxi(vk->ndeferredBuffers + 1, 8) * 2;
    VKNVGBuffer *arr = (VKNVGBuffer *)realloc(vk->deferredBuffers, sizeof(VKNVGBuffer) * cap);
    if (arr == nullptr) {
      vknvg_destroyBuffer(vk->createInfo.device, vk->createInfo.allocator, &buf);
      return;
    }
    vk->deferredBuffers = arr;
    vk->cdeferredBuffers = cap;
  }
  vk->deferredBuffers[vk->ndeferredBuffers++] = buf;
}

static void vknvg_deferDescPool(VKNVGcontext *vk, VkDescriptorPool pool) {
  if (pool == VK_NULL_HANDLE) {
    return;
  }
  if (vk->ndeferredDescPools + 1 > vk->cdeferredDescPools) {
    int cap = vknvg_maxi(vk->ndeferredDescPools + 1, 4) * 2;
    VkDescriptorPool *arr = (VkDescriptorPool *)realloc(vk->deferredDescPools, sizeof(VkDescriptorPool) * cap);
    if (arr == nullptr) {
      vkDestroyDescriptorPool(vk->createInfo.device, pool, vk->createInfo.allocator);
      return;
    }
    vk->deferredDescPools = arr;
    vk->cdeferredDescPools = cap;
  }
  vk->deferredDescPools[vk->ndeferredDescPools++] = pool;
}

static void vknvg_flushDeferredResources(VKNVGcontext *vk) {
  VkDevice device = vk->createInfo.device;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;
  for (int i = 0; i < vk->ndeferredBuffers; ++i) {
    vknvg_destroyBuffer(device, allocator, &vk->deferredBuffers[i]);
  }
  vk->ndeferredBuffers = 0;
  for (int i = 0; i < vk->ndeferredDescPools; ++i) {
    if (vk->deferredDescPools[i] != VK_NULL_HANDLE) {
      vkDestroyDescriptorPool(device, vk->deferredDescPools[i], allocator);
    }
  }
  vk->ndeferredDescPools = 0;
}

static void vknvg_UpdateBuffer(VkDevice device, const VkAllocationCallbacks *allocator, VKNVGBuffer *buffer, VkPhysicalDeviceMemoryProperties memoryProperties, VkBufferUsageFlags usage, VkFlags memory_type, void *data, uint32_t size) {
  if (size == 0) {
    return;
  }
  if (buffer->size < size) {
    vknvg_destroyBuffer(device, allocator, buffer);
    *buffer = vknvg_createBuffer(device, memoryProperties, allocator, usage, memory_type, data, size);
  } else {
    memcpy(buffer->mapped, data, size);
  }
}

static void vknvg_AppendBuffer(VKNVGcontext *vk, VKNVGBuffer *buffer, VkBufferUsageFlags usage, VkFlags memory_type, const void *data, uint32_t bytes, uint32_t minInitialCapacity, uint32_t *baseCount, uint32_t elemStride) {
  if (bytes == 0) {
    return;
  }
  VkDevice device = vk->createInfo.device;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;
  uint32_t byteOffset = (*baseCount) * elemStride;
  if (!buffer->initialised || (uint64_t)byteOffset + (uint64_t)bytes > buffer->size) {
    if (buffer->initialised) {
      if (vk->inHostFrame) {
        vknvg_deferBuffer(vk, *buffer);
        memset(buffer, 0, sizeof(*buffer));
      } else {
        vknvg_destroyBuffer(device, allocator, buffer);
      }
    }
    uint32_t desired = bytes;
    if (desired < minInitialCapacity) {
      desired = minInitialCapacity;
    }
    uint32_t doubled = (uint32_t)(byteOffset + bytes) * 2u;
    if (doubled > desired) {
      desired = doubled;
    }
    *buffer = vknvg_createBufferWithCapacity(device, vk->memoryProperties, allocator, usage, memory_type, desired);
    *baseCount = 0;
    byteOffset = 0;
  }
  memcpy((unsigned char *)buffer->mapped + byteOffset, data, bytes);
}

static VkShaderModule vknvg_createShaderModule(VkDevice device, const void *code, size_t size, const VkAllocationCallbacks *allocator) {

  VkShaderModuleCreateInfo moduleCreateInfo = {VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, nullptr, 0, size, (const uint32_t *)code};
  VkShaderModule module;
  NVGVK_CHECK_RESULT(vkCreateShaderModule(device, &moduleCreateInfo, allocator, &module));
  return module;
}
static VkBlendFactor vknvg_NVGblendFactorToVkBlendFactor(enum NVGblendFactor factor) {
  switch (factor) {
  case NVG_ZERO:
    return VK_BLEND_FACTOR_ZERO;
  case NVG_ONE:
    return VK_BLEND_FACTOR_ONE;
  case NVG_SRC_COLOR:
    return VK_BLEND_FACTOR_SRC_COLOR;
  case NVG_ONE_MINUS_SRC_COLOR:
    return VK_BLEND_FACTOR_ONE_MINUS_SRC_COLOR;
  case NVG_DST_COLOR:
    return VK_BLEND_FACTOR_DST_COLOR;
  case NVG_ONE_MINUS_DST_COLOR:
    return VK_BLEND_FACTOR_ONE_MINUS_DST_COLOR;
  case NVG_SRC_ALPHA:
    return VK_BLEND_FACTOR_SRC_ALPHA;
  case NVG_ONE_MINUS_SRC_ALPHA:
    return VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
  case NVG_DST_ALPHA:
    return VK_BLEND_FACTOR_DST_ALPHA;
  case NVG_ONE_MINUS_DST_ALPHA:
    return VK_BLEND_FACTOR_ONE_MINUS_DST_ALPHA;
  case NVG_SRC_ALPHA_SATURATE:
    return VK_BLEND_FACTOR_SRC_ALPHA_SATURATE;
  default:
    return VK_BLEND_FACTOR_MAX_ENUM;
  }
}

static VkPipelineColorBlendAttachmentState vknvg_compositOperationToColorBlendAttachmentState(NVGcompositeOperationState compositeOperation) {
#ifdef __cplusplus
  VkPipelineColorBlendAttachmentState state = {};
#else
  VkPipelineColorBlendAttachmentState state = {0};
#endif
  state.blendEnable = VK_TRUE;
  state.colorBlendOp = VK_BLEND_OP_ADD;
  state.alphaBlendOp = VK_BLEND_OP_ADD;
  state.colorWriteMask = 0xf;

  state.srcColorBlendFactor = vknvg_NVGblendFactorToVkBlendFactor((enum NVGblendFactor)compositeOperation.srcRGB);
  state.srcAlphaBlendFactor = vknvg_NVGblendFactorToVkBlendFactor((enum NVGblendFactor)compositeOperation.srcAlpha);
  state.dstColorBlendFactor = vknvg_NVGblendFactorToVkBlendFactor((enum NVGblendFactor)compositeOperation.dstRGB);
  state.dstAlphaBlendFactor = vknvg_NVGblendFactorToVkBlendFactor((enum NVGblendFactor)compositeOperation.dstAlpha);

  if (state.srcColorBlendFactor == VK_BLEND_FACTOR_MAX_ENUM ||
      state.srcAlphaBlendFactor == VK_BLEND_FACTOR_MAX_ENUM ||
      state.dstColorBlendFactor == VK_BLEND_FACTOR_MAX_ENUM ||
      state.dstAlphaBlendFactor == VK_BLEND_FACTOR_MAX_ENUM) {
    //default blend if failed convert
    state.srcColorBlendFactor = VK_BLEND_FACTOR_ONE;
    state.srcAlphaBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
    state.dstColorBlendFactor = VK_BLEND_FACTOR_ONE;
    state.dstAlphaBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
  }

  return state;
}

static VkDescriptorSetLayout vknvg_createDescriptorSetLayout(VkDevice device, const VkAllocationCallbacks *allocator) {
  const VkDescriptorSetLayoutBinding layout_binding[3] = {
      {
          0,
          VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
          1,
          VK_SHADER_STAGE_VERTEX_BIT,
          nullptr,
      },
      {
          1,
          VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
          1,
          VK_SHADER_STAGE_FRAGMENT_BIT,
          nullptr,
      },
      {
          2,
          VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,
          1,
          VK_SHADER_STAGE_FRAGMENT_BIT,
          nullptr,
      }};
  const VkDescriptorSetLayoutCreateInfo descriptor_layout = {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, nullptr, 0, 3, layout_binding};

  VkDescriptorSetLayout descLayout;
  NVGVK_CHECK_RESULT(vkCreateDescriptorSetLayout(device, &descriptor_layout, allocator, &descLayout));

  return descLayout;
}

static VkDescriptorPool vknvg_createDescriptorPool(VkDevice device, uint32_t count, const VkAllocationCallbacks *allocator) {

  const VkDescriptorPoolSize type_count[3] = {
      {VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT, 2 * count},
      {VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 4 * count},
      {VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 2 * count},
  };
  const VkDescriptorPoolCreateInfo descriptor_pool = {VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, nullptr, 0, count * 2, 3, type_count};
  VkDescriptorPool descPool;
  NVGVK_CHECK_RESULT(vkCreateDescriptorPool(device, &descriptor_pool, allocator, &descPool));
  return descPool;
}
static VkPipelineLayout vknvg_createPipelineLayout(VkDevice device, VkDescriptorSetLayout descLayout, const VkAllocationCallbacks *allocator) {
  VkPipelineLayoutCreateInfo pipelineLayoutCreateInfo = {VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
  pipelineLayoutCreateInfo.setLayoutCount = 1;
  pipelineLayoutCreateInfo.pSetLayouts = &descLayout;

  VkPipelineLayout pipelineLayout;

  NVGVK_CHECK_RESULT(vkCreatePipelineLayout(device, &pipelineLayoutCreateInfo, allocator,
                                            &pipelineLayout));

  return pipelineLayout;
}

static VkPipelineDepthStencilStateCreateInfo initializeDepthStencilCreateInfo(VKNVGCreatePipelineKey *pipelinekey) {

  VkPipelineDepthStencilStateCreateInfo ds = {VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO};
  if (pipelinekey->stencilStroke) {
    ds.depthWriteEnable = VK_FALSE;
    ds.depthTestEnable = VK_TRUE;
    ds.depthCompareOp = VK_COMPARE_OP_LESS_OR_EQUAL;
    ds.depthBoundsTestEnable = VK_FALSE;

    ds.stencilTestEnable = VK_TRUE;
    ds.front.failOp = VK_STENCIL_OP_KEEP;
    ds.front.depthFailOp = VK_STENCIL_OP_KEEP;
    ds.front.passOp = VK_STENCIL_OP_KEEP;
    ds.front.compareOp = VK_COMPARE_OP_EQUAL;
    ds.front.reference = 0x00;
    ds.front.compareMask = 0xff;
    ds.front.writeMask = 0xff;
    ds.back = ds.front;
    ds.back.passOp = VK_STENCIL_OP_DECREMENT_AND_CLAMP;
    switch (pipelinekey->stencilStroke)
    {
      case VKNVG_STENCIL_STROKE_FILL:
        ds.front.passOp = VK_STENCIL_OP_INCREMENT_AND_CLAMP;
        ds.back.passOp = VK_STENCIL_OP_DECREMENT_AND_CLAMP;
        break;
      case VKNVG_STENCIL_STROKE_DRAW_AA:
        ds.front.passOp = VK_STENCIL_OP_KEEP;
        ds.back.passOp = VK_STENCIL_OP_KEEP;
        break;
      case VKNVG_STENCIL_STROKE_CLEAR:
        ds.front.failOp = VK_STENCIL_OP_ZERO;
        ds.front.depthFailOp = VK_STENCIL_OP_ZERO;
        ds.front.passOp = VK_STENCIL_OP_ZERO;
        ds.front.compareOp = VK_COMPARE_OP_ALWAYS;
        ds.back = ds.front;
        break;
    }
    return ds;
  }
  ds.depthWriteEnable = VK_FALSE;
  ds.depthTestEnable = VK_TRUE;
  ds.depthCompareOp = VK_COMPARE_OP_LESS_OR_EQUAL;
  ds.depthBoundsTestEnable = VK_FALSE;
  ds.stencilTestEnable = VK_FALSE;
  ds.back.failOp = VK_STENCIL_OP_KEEP;
  ds.back.passOp = VK_STENCIL_OP_KEEP;
  ds.back.compareOp = VK_COMPARE_OP_ALWAYS;
  if (pipelinekey->stencilFill) {
    ds.stencilTestEnable = VK_TRUE;
    ds.front.compareOp = VK_COMPARE_OP_ALWAYS;
    ds.front.failOp = VK_STENCIL_OP_KEEP;
    ds.front.depthFailOp = VK_STENCIL_OP_KEEP;
    ds.front.passOp = VK_STENCIL_OP_INCREMENT_AND_WRAP;
    ds.front.reference = 0x0;
    ds.front.compareMask = 0xff;
    ds.front.writeMask = 0xff;
    ds.back = ds.front;
    ds.back.passOp = VK_STENCIL_OP_DECREMENT_AND_WRAP;
  } else if (pipelinekey->stencilTest) {
    ds.stencilTestEnable = VK_TRUE;
    if (pipelinekey->edgeAA) {
      ds.front.compareOp = VK_COMPARE_OP_EQUAL;
      ds.front.reference = 0x0;
      ds.front.compareMask = 0xff;
      ds.front.writeMask = 0xff;
      ds.front.failOp = VK_STENCIL_OP_KEEP;
      ds.front.depthFailOp = VK_STENCIL_OP_KEEP;
      ds.front.passOp = VK_STENCIL_OP_KEEP;
      ds.back = ds.front;
    } else {
      ds.front.compareOp = VK_COMPARE_OP_NOT_EQUAL;
      ds.front.reference = 0x0;
      ds.front.compareMask = 0xff;
      ds.front.writeMask = 0xff;
      ds.front.failOp = VK_STENCIL_OP_ZERO;
      ds.front.depthFailOp = VK_STENCIL_OP_ZERO;
      ds.front.passOp = VK_STENCIL_OP_ZERO;
      ds.back = ds.front;
    }
  }

  return ds;
}
static VKNVGPipeline *vknvg_createPipeline(VKNVGcontext *vk, VKNVGCreatePipelineKey *pipelinekey) {

  VkDevice device = vk->createInfo.device;
  VkPipelineLayout pipelineLayout = vk->pipelineLayout;
  VkRenderPass renderpass = vk->createInfo.renderpass;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;

  VkDescriptorSetLayout descLayout = vk->descLayout;
  VkShaderModule vert_shader = vk->fillVertShader;
  VkShaderModule frag_shader = vk->fillFragShader;
  VkShaderModule frag_shader_aa = vk->fillFragShaderAA;
#ifdef __cplusplus
  VkVertexInputBindingDescription vi_bindings[1] = {{}};
#else
  VkVertexInputBindingDescription vi_bindings[1] = {{0}};
#endif
  vi_bindings[0].binding = 0;
  vi_bindings[0].stride = sizeof(NVGvertex);
  vi_bindings[0].inputRate = VK_VERTEX_INPUT_RATE_VERTEX;

  VkVertexInputAttributeDescription vi_attrs[2] = {
#ifdef __cplusplus
      {},
#else
      {0},
#endif
  };
  vi_attrs[0].binding = 0;
  vi_attrs[0].location = 0;
  vi_attrs[0].format = VK_FORMAT_R32G32_SFLOAT;
  vi_attrs[0].offset = 0;
  vi_attrs[1].binding = 0;
  vi_attrs[1].location = 1;
  vi_attrs[1].format = VK_FORMAT_R32G32_SFLOAT;
  vi_attrs[1].offset = (2 * sizeof(float));

  VkPipelineVertexInputStateCreateInfo vi = {VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
  vi.vertexBindingDescriptionCount = 1;
  vi.pVertexBindingDescriptions = vi_bindings;
  vi.vertexAttributeDescriptionCount = 2;
  vi.pVertexAttributeDescriptions = vi_attrs;

  VkPipelineInputAssemblyStateCreateInfo ia = {VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO};
  ia.topology = pipelinekey->topology;

  VkPipelineRasterizationStateCreateInfo rs = {VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO};
  rs.polygonMode = VK_POLYGON_MODE_FILL;
  rs.cullMode = VK_CULL_MODE_BACK_BIT;
  rs.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
  rs.depthClampEnable = VK_FALSE;
  rs.rasterizerDiscardEnable = VK_FALSE;
  rs.depthBiasEnable = VK_FALSE;
  rs.lineWidth = 1.0f;

  VkPipelineColorBlendAttachmentState colorblend = vknvg_compositOperationToColorBlendAttachmentState(pipelinekey->compositOperation);

  if (pipelinekey->stencilStroke == VKNVG_STENCIL_STROKE_CLEAR) {
    colorblend.colorWriteMask = 0;
  }

  if (pipelinekey->stencilFill) {
    rs.cullMode = VK_CULL_MODE_NONE;
    colorblend.colorWriteMask = 0;
  }

  VkPipelineColorBlendStateCreateInfo cb = {VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO};
  cb.attachmentCount = 1;
  cb.pAttachments = &colorblend;

  VkPipelineViewportStateCreateInfo vp = {VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO};
  vp.viewportCount = 1;
  vp.scissorCount = 1;

  #define NUM_DYNAMIC_STATES 2
  VkDynamicState dynamicStateEnables[NUM_DYNAMIC_STATES] = {
      VK_DYNAMIC_STATE_VIEWPORT,
      VK_DYNAMIC_STATE_SCISSOR};

  VkPipelineDynamicStateCreateInfo dynamicState = {VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO};
  dynamicState.dynamicStateCount = 2;
  dynamicState.pDynamicStates = dynamicStateEnables;

  VkPipelineDepthStencilStateCreateInfo ds = initializeDepthStencilCreateInfo(pipelinekey);

  VkPipelineMultisampleStateCreateInfo ms = {VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO};
  ms.pSampleMask = nullptr;
  ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

  VkPipelineShaderStageCreateInfo shaderStages[2] = {{VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO}, {VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO}};
  shaderStages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
  shaderStages[0].module = vert_shader;
  shaderStages[0].pName = "main";

  shaderStages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
  shaderStages[1].module = frag_shader;
  shaderStages[1].pName = "main";
  if (pipelinekey->edgeAAShader) {
    shaderStages[1].module = frag_shader_aa;
  }

  VkGraphicsPipelineCreateInfo pipelineCreateInfo = {VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO};
  pipelineCreateInfo.layout = pipelineLayout;
  pipelineCreateInfo.stageCount = 2;
  pipelineCreateInfo.pStages = shaderStages;
  pipelineCreateInfo.pVertexInputState = &vi;
  pipelineCreateInfo.pInputAssemblyState = &ia;
  pipelineCreateInfo.pRasterizationState = &rs;
  pipelineCreateInfo.pColorBlendState = &cb;
  pipelineCreateInfo.pMultisampleState = &ms;
  pipelineCreateInfo.pViewportState = &vp;
  pipelineCreateInfo.pDepthStencilState = &ds;
  pipelineCreateInfo.renderPass = renderpass;
  pipelineCreateInfo.pDynamicState = &dynamicState;

  VkPipeline pipeline;
  NVGVK_CHECK_RESULT(vkCreateGraphicsPipelines(device, 0, 1, &pipelineCreateInfo, allocator, &pipeline));

  VKNVGPipeline *ret = vknvg_allocPipeline(vk);

  ret->create_key = *pipelinekey;
  ret->pipeline = pipeline;
  return ret;
}

static VkPipeline vknvg_bindPipeline(VKNVGcontext *vk, VkCommandBuffer cmdBuffer, VKNVGCreatePipelineKey *pipelinekey) {
  VKNVGPipeline *pipeline = vknvg_findPipeline(vk, pipelinekey);
  if (!pipeline) {
    pipeline = vknvg_createPipeline(vk, pipelinekey);
  }
  if (pipeline != vk->currentPipeline) {
    vkCmdBindPipeline(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline->pipeline);
    vk->currentPipeline = pipeline;
  }
  return pipeline->pipeline;
}

static int vknvg_UpdateTexture(VkDevice device, VKNVGtexture *tex, int dx, int dy, int w, int h, const unsigned char *data) {

  VkMemoryRequirements mem_reqs;
  vkGetImageMemoryRequirements(device, tex->image, &mem_reqs);
  VkImageSubresource subres = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0};
  VkSubresourceLayout layout;
  void *bindptr;
  /* Get the subresource layout so we know what the row pitch is */
  vkGetImageSubresourceLayout(device, tex->image, &subres, &layout);
  NVGVK_CHECK_RESULT(vkMapMemory(device, tex->mem, 0, mem_reqs.size, 0, &bindptr));
  int comp_size = (tex->type == NVG_TEXTURE_RGBA) ? 4 : 1;
  for (int y = 0; y < h; ++y) {
    char *src = (char *)data + ((dy + y) * (tex->width * comp_size)) + (dx * comp_size);
    char *dest = (char *)bindptr + ((dy + y) * layout.rowPitch) + (dx * comp_size);
    memcpy(dest, src, w * comp_size);
  }
  vkUnmapMemory(device, tex->mem);
  return 1;
}

// call it after vknvg_UpdateTexture
static void vknvg_InitTexture(VkCommandBuffer cmdbuffer, VkQueue queue, VKNVGtexture *tex) {
#ifdef __cplusplus
    VkCommandBufferBeginInfo beginInfo = {};
#else
    VkCommandBufferBeginInfo beginInfo = {0};
#endif
    beginInfo.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    beginInfo.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;

    vkBeginCommandBuffer( cmdbuffer, &beginInfo );
    
#ifdef __cplusplus
    VkImageMemoryBarrier layoutTransitionBarrier = {};
#else
    VkImageMemoryBarrier layoutTransitionBarrier = {0};
#endif
    layoutTransitionBarrier.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
    layoutTransitionBarrier.srcAccessMask = 0;
    layoutTransitionBarrier.dstAccessMask = 0;
    layoutTransitionBarrier.oldLayout = VK_IMAGE_LAYOUT_PREINITIALIZED;
    layoutTransitionBarrier.newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
    layoutTransitionBarrier.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    layoutTransitionBarrier.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    layoutTransitionBarrier.image = tex->image;
    VkImageSubresourceRange resourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
    layoutTransitionBarrier.subresourceRange = resourceRange;

    vkCmdPipelineBarrier(   cmdbuffer, 
                            VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, 
                            VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, 
                            0,
                            0, NULL,
                            0, NULL, 
                            1, &layoutTransitionBarrier );

    vkEndCommandBuffer( cmdbuffer );

    VkPipelineStageFlags waitStageMash[] = { VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT };
#ifdef __cplusplus
    VkSubmitInfo submitInfo = {};
#else
    VkSubmitInfo submitInfo = {0};
#endif
    submitInfo.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    submitInfo.waitSemaphoreCount = 0;
    submitInfo.pWaitSemaphores = NULL;
    submitInfo.pWaitDstStageMask = waitStageMash;
    submitInfo.commandBufferCount = 1;
    submitInfo.pCommandBuffers = &cmdbuffer;
    submitInfo.signalSemaphoreCount = 0;
    submitInfo.pSignalSemaphores = NULL;
    vkQueueSubmit( queue, 1, &submitInfo, VK_NULL_HANDLE );
    vkQueueWaitIdle(queue);
    vkResetCommandBuffer( cmdbuffer, 0 );
    tex->imageLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
}

static int vknvg_maxVertCount(const NVGpath *paths, int npaths) {
  int i, count = 0;
  for (i = 0; i < npaths; i++) {
    count += paths[i].nfill;
    count += paths[i].nstroke;
  }
  return count;
}

#ifndef USE_TOPOLOGY_TRIANGLE_FAN
static int vknvg_maxVertCountList(const NVGpath *paths, int npaths) {
  int i, count = 0;
  for (i = 0; i < npaths; i++) {
    if (paths[i].nfill > 2) {
      count += (paths[i].nfill - 2) * 3;
    }
    count += paths[i].nstroke;
  }
  return count;
}
#endif

static VKNVGcall *vknvg_allocCall(VKNVGcontext *vk) {
  VKNVGcall *ret = nullptr;
  if (vk->ncalls + 1 > vk->ccalls) {
    VKNVGcall *calls;
    int ccalls = vknvg_maxi(vk->ncalls + 1, 128) + vk->ccalls / 2; // 1.5x Overallocate
    calls = (VKNVGcall *)realloc(vk->calls, sizeof(VKNVGcall) * ccalls);
    if (calls == nullptr)
      return nullptr;
    vk->calls = calls;
    vk->ccalls = ccalls;
  }
  ret = &vk->calls[vk->ncalls++];
  memset(ret, 0, sizeof(VKNVGcall));
  return ret;
}

static int vknvg_allocPaths(VKNVGcontext *vk, int n) {
  int ret = 0;
  if (vk->npaths + n > vk->cpaths) {
    VKNVGpath *paths;
    int cpaths = vknvg_maxi(vk->npaths + n, 128) + vk->cpaths / 2; // 1.5x Overallocate
    paths = (VKNVGpath *)realloc(vk->paths, sizeof(VKNVGpath) * cpaths);
    if (paths == nullptr)
      return -1;
    vk->paths = paths;
    vk->cpaths = cpaths;
  }
  ret = vk->npaths;
  vk->npaths += n;
  return ret;
}

static int vknvg_allocVerts(VKNVGcontext *vk, int n) {
  int ret = 0;
  if (vk->nverts + n > vk->cverts) {
    NVGvertex *verts;
    int cverts = vknvg_maxi(vk->nverts + n, 4096) + vk->cverts / 2; // 1.5x Overallocate
    verts = (NVGvertex *)realloc(vk->verts, sizeof(NVGvertex) * cverts);
    if (verts == nullptr)
      return -1;
    vk->verts = verts;
    vk->cverts = cverts;
  }
  ret = vk->nverts;
  vk->nverts += n;
  return ret;
}

static int vknvg_allocFragUniforms(VKNVGcontext *vk, int n) {
  int ret = 0, structSize = vk->fragSize;
  if (vk->nuniforms + n > vk->cuniforms) {
    unsigned char *uniforms;
    int cuniforms = vknvg_maxi(vk->nuniforms + n, 128) + vk->cuniforms / 2; // 1.5x Overallocate
    uniforms = (unsigned char *)realloc(vk->uniforms, structSize * cuniforms);
    if (uniforms == nullptr)
      return -1;
    vk->uniforms = uniforms;
    vk->cuniforms = cuniforms;
  }
  ret = vk->nuniforms * structSize;
  vk->nuniforms += n;
  return ret;
}
static VKNVGfragUniforms *vknvg_fragUniformPtr(VKNVGcontext *vk, int i) {
  return (VKNVGfragUniforms *)&vk->uniforms[i];
}

static void vknvg_vset(NVGvertex *vtx, float x, float y, float u, float v) {
  vtx->x = x;
  vtx->y = y;
  vtx->u = u;
  vtx->v = v;
}

static void vknvg_setUniforms(VKNVGcontext *vk, VkDescriptorSet descSet, int uniformOffset, int image) {
  VkDevice device = vk->createInfo.device;
  uint32_t currentFrame = *vk->createInfo.currentFrame;

  VkWriteDescriptorSet writes[3] = {{VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET}, {VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET}, {VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET}};

#ifdef __cplusplus
  VkDescriptorBufferInfo vertUniformBufferInfo = {};
#else
  VkDescriptorBufferInfo vertUniformBufferInfo = {0};
#endif
  vertUniformBufferInfo.buffer = vk->vertUniformBuffer[currentFrame].buffer;
  vertUniformBufferInfo.offset = 0;
  vertUniformBufferInfo.range = sizeof(vk->view);

  writes[0].dstSet = descSet;
  writes[0].descriptorCount = 1;
  writes[0].descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
  writes[0].pBufferInfo = &vertUniformBufferInfo;
  writes[0].dstArrayElement = 0;
  writes[0].dstBinding = 0;

#ifdef __cplusplus
  VkDescriptorBufferInfo uniform_buffer_info = {};
#else
  VkDescriptorBufferInfo uniform_buffer_info = {0};
#endif
  uniform_buffer_info.buffer = vk->fragUniformBuffer[currentFrame].buffer;
  uniform_buffer_info.offset = uniformOffset;
  uniform_buffer_info.range = sizeof(VKNVGfragUniforms);

  writes[1].dstSet = descSet;
  writes[1].descriptorCount = 1;
  writes[1].descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
  writes[1].pBufferInfo = &uniform_buffer_info;
  writes[1].dstBinding = 1;

  VkDescriptorImageInfo image_info;

  VKNVGtexture *tex = nullptr;
  if (image != 0) {
    tex = vknvg_findTexture(vk, image);
  }
  if (tex == nullptr) {
    tex = &vk->dummyTexture;
  }

  image_info.imageLayout = tex->imageLayout;
  image_info.imageView = tex->view;
  image_info.sampler = tex->sampler;

  writes[2].dstSet = descSet;
  writes[2].dstBinding = 2;
  writes[2].descriptorCount = 1;
  writes[2].descriptorType = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
  writes[2].pImageInfo = &image_info;

  vkUpdateDescriptorSets(device, 3, writes, 0, nullptr);
}

static void vknvg_fill(VKNVGcontext *vk, VKNVGcall *call, uint32_t descriptor_offset) {
  VKNVGpath *paths = &vk->paths[call->pathOffset];
  int npaths = call->pathCount;

  VkDevice device = vk->createInfo.device;
  uint32_t currentFrame = *vk->createInfo.currentFrame;
  VkCommandBuffer cmdBuffer = vk->createInfo.cmdBuffer[currentFrame];

#ifdef __cplusplus
  VKNVGCreatePipelineKey pipelinekey = {};
#else
  VKNVGCreatePipelineKey pipelinekey = {0};
#endif
  pipelinekey.compositOperation = call->compositOperation;
#ifndef USE_TOPOLOGY_TRIANGLE_FAN
  pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
#else
  pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_FAN;
#endif
  pipelinekey.stencilFill = true;
  pipelinekey.edgeAAShader = vk->flags & NVG_ANTIALIAS;

  vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);

  vknvg_setUniforms(vk, vk->uniformDescriptorSet1[descriptor_offset], call->uniformOffset + (int)vk->batchUniformBaseBytes, call->image);
  vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet1[descriptor_offset], 0, nullptr);

  for (int i = 0; i < npaths; i++) {
    if (paths[i].fillCount <= 0) continue;
    const VkDeviceSize offsets[1] = {(vk->batchVertBase + paths[i].fillOffset) * sizeof(NVGvertex)};
    vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
    vkCmdDraw(cmdBuffer, paths[i].fillCount, 1, 0, 0);
  }

  vknvg_setUniforms(vk, vk->uniformDescriptorSet2[descriptor_offset], call->uniformOffset + vk->fragSize + (int)vk->batchUniformBaseBytes, call->image);
  vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet2[descriptor_offset], 0, nullptr);

  if (vk->flags & NVG_ANTIALIAS) {

    pipelinekey.compositOperation = call->compositOperation;
    pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP;
    pipelinekey.stencilFill = false;
    pipelinekey.stencilTest = true;
    pipelinekey.edgeAA = true;
    vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);
    // Draw fringes
    for (int i = 0; i < npaths; ++i) {
      if (paths[i].strokeCount <= 0) continue;
      const VkDeviceSize offsets[1] = {(vk->batchVertBase + paths[i].strokeOffset) * sizeof(NVGvertex)};
      vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
      vkCmdDraw(cmdBuffer, paths[i].strokeCount, 1, 0, 0);
    }
  }

  pipelinekey.compositOperation = call->compositOperation;
  pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP;
  pipelinekey.stencilFill = false;
  pipelinekey.stencilTest = true;
  pipelinekey.edgeAA = false;
  vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);

  const VkDeviceSize offsets[1] = {(vk->batchVertBase + call->triangleOffset) * sizeof(NVGvertex)};
  vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
  vkCmdDraw(cmdBuffer, call->triangleCount, 1, 0, 0);
}

static void vknvg_convexFill(VKNVGcontext *vk, VKNVGcall *call, uint32_t descriptor_offset) {
  VKNVGpath *paths = &vk->paths[call->pathOffset];
  int npaths = call->pathCount;

  VkDevice device = vk->createInfo.device;
  uint32_t currentFrame = *vk->createInfo.currentFrame;
  VkCommandBuffer cmdBuffer = vk->createInfo.cmdBuffer[currentFrame];
  
#ifdef __cplusplus
  VKNVGCreatePipelineKey pipelinekey = {};
#else
  VKNVGCreatePipelineKey pipelinekey = {0};
#endif
  pipelinekey.compositOperation = call->compositOperation;
#ifndef USE_TOPOLOGY_TRIANGLE_FAN
  pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
#else
  pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_FAN;
#endif
  pipelinekey.edgeAAShader = vk->flags & NVG_ANTIALIAS;

  vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);


  vknvg_setUniforms(vk, vk->uniformDescriptorSet1[descriptor_offset], call->uniformOffset + (int)vk->batchUniformBaseBytes, call->image);
  vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet1[descriptor_offset], 0, nullptr);

  for (int i = 0; i < npaths; ++i) {
    if (paths[i].fillCount <= 0) continue;
    const VkDeviceSize offsets[1] = {(vk->batchVertBase + paths[i].fillOffset) * sizeof(NVGvertex)};
    vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
    vkCmdDraw(cmdBuffer, paths[i].fillCount, 1, 0, 0);
  }
  if (vk->flags & NVG_ANTIALIAS) {
    pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP;
    vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);

    // Draw fringes
    for (int i = 0; i < npaths; ++i) {
      if (paths[i].strokeCount <= 0) continue;
      const VkDeviceSize offsets[1] = {(vk->batchVertBase + paths[i].strokeOffset) * sizeof(NVGvertex)};
      vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
      vkCmdDraw(cmdBuffer, paths[i].strokeCount, 1, 0, 0);
    }
  }
}

static void vknvg_stroke(VKNVGcontext *vk, VKNVGcall *call, uint32_t descriptor_offset) {
  VkDevice device = vk->createInfo.device;
  uint32_t currentFrame = *vk->createInfo.currentFrame;
  VkCommandBuffer cmdBuffer = vk->createInfo.cmdBuffer[currentFrame];

    VKNVGpath *paths = &vk->paths[call->pathOffset];
  int npaths = call->pathCount;

  if (vk->flags & NVG_STENCIL_STROKES) {
    vknvg_setUniforms(vk, vk->uniformDescriptorSet1[descriptor_offset], call->uniformOffset + (int)vk->batchUniformBaseBytes, call->image);
    vknvg_setUniforms(vk, vk->uniformDescriptorSet2[descriptor_offset], call->uniformOffset + vk->fragSize + (int)vk->batchUniformBaseBytes, call->image);

#ifdef __cplusplus
    VKNVGCreatePipelineKey pipelinekey = {};
#else
    VKNVGCreatePipelineKey pipelinekey = {0};
#endif
    pipelinekey.compositOperation = call->compositOperation;
    pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP;

    pipelinekey.edgeAAShader = false;
    pipelinekey.edgeAAShader = vk->flags & NVG_ANTIALIAS;    
    
    // Fill stencil with 1 if stencil EQUAL passes 
    pipelinekey.stencilStroke = VKNVG_STENCIL_STROKE_FILL;

    vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);
    vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet2[descriptor_offset], 0, nullptr);

    VkDeviceSize offsets[] = {0};
    for (int i = 0; i < npaths; ++i) {
      if (paths[i].strokeCount <= 0) continue;
      offsets[0] = (vk->batchVertBase + paths[i].strokeOffset) * sizeof(NVGvertex);
      vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
      vkCmdDraw(cmdBuffer, paths[i].strokeCount, 1, 0, 0);
    }

    // //Draw AA shape if stencil EQUAL passes
     pipelinekey.stencilStroke = VKNVG_STENCIL_STROKE_DRAW_AA;
     vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);
     vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet1[descriptor_offset], 0, nullptr);

     for (int i = 0; i < npaths; ++i) {
       if (paths[i].strokeCount <= 0) continue;
       offsets[0] = (vk->batchVertBase + paths[i].strokeOffset) * sizeof(NVGvertex);
       vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
       vkCmdDraw(cmdBuffer, paths[i].strokeCount, 1, 0, 0);
     }

     // Fill stencil with 0, always
     pipelinekey.stencilStroke = VKNVG_STENCIL_STROKE_CLEAR;
     vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);
     vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet1[descriptor_offset], 0, nullptr);

     for (int i = 0; i < npaths; ++i) {
       if (paths[i].strokeCount <= 0) continue;
       offsets[0] = (vk->batchVertBase + paths[i].strokeOffset) * sizeof(NVGvertex);
       vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
       vkCmdDraw(cmdBuffer, paths[i].strokeCount, 1, 0, 0);
     }
  } else {

#ifdef __cplusplus
    VKNVGCreatePipelineKey pipelinekey = {};
#else
    VKNVGCreatePipelineKey pipelinekey = {0};
#endif

    pipelinekey.compositOperation = call->compositOperation;
    pipelinekey.stencilFill = false;
    pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP;
    pipelinekey.edgeAAShader = vk->flags & NVG_ANTIALIAS;

    vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);
    vknvg_setUniforms(vk, vk->uniformDescriptorSet1[descriptor_offset], call->uniformOffset + (int)vk->batchUniformBaseBytes, call->image);
    vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet1[descriptor_offset], 0, nullptr);
    // Draw Strokes

    VkDeviceSize offsets[] = {0};
    for (int i = 0; i < npaths; ++i) {
      if (paths[i].strokeCount <= 0) continue;
      offsets[0] = (vk->batchVertBase + paths[i].strokeOffset) * sizeof(NVGvertex);
      vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);
      vkCmdDraw(cmdBuffer, paths[i].strokeCount, 1, 0, 0);
    }
  }
}

static void vknvg_triangles(VKNVGcontext *vk, VKNVGcall *call, uint32_t descriptor_offset) {
  if (call->triangleCount == 0) {
    return;
  }
  VkDevice device = vk->createInfo.device;
  uint32_t currentFrame = *vk->createInfo.currentFrame;
  VkCommandBuffer cmdBuffer = vk->createInfo.cmdBuffer[currentFrame];

#ifdef __cplusplus
  VKNVGCreatePipelineKey pipelinekey = {};
#else
  VKNVGCreatePipelineKey pipelinekey = {0};
#endif
  pipelinekey.compositOperation = call->compositOperation;
  pipelinekey.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
  pipelinekey.stencilFill = false;
  pipelinekey.edgeAAShader = vk->flags & NVG_ANTIALIAS;

  vknvg_bindPipeline(vk, cmdBuffer, &pipelinekey);
  vknvg_setUniforms(vk, vk->uniformDescriptorSet1[descriptor_offset], call->uniformOffset + (int)vk->batchUniformBaseBytes, call->image);
  vkCmdBindDescriptorSets(cmdBuffer, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipelineLayout, 0, 1, &vk->uniformDescriptorSet1[descriptor_offset], 0, nullptr);

  const VkDeviceSize offsets[1] = {(vk->batchVertBase + call->triangleOffset) * sizeof(NVGvertex)};
  vkCmdBindVertexBuffers(cmdBuffer, 0, 1, &vk->vertexBuffer[currentFrame].buffer, offsets);

  vkCmdDraw(cmdBuffer, call->triangleCount, 1, 0, 0);
}
///==================================================================================================================
static int vknvg_createTextureInto(VKNVGcontext *vk, VKNVGtexture *tex, int type, int w, int h, int imageFlags, const unsigned char *data);

static int vknvg_renderCreate(void *uptr) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;
  VkDevice device = vk->createInfo.device;
  VkRenderPass renderpass = vk->createInfo.renderpass;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;

  vkGetPhysicalDeviceMemoryProperties(vk->createInfo.gpu, &vk->memoryProperties);
  vkGetPhysicalDeviceProperties(vk->createInfo.gpu, &vk->gpuProperties);

  const uint32_t fillVertShader[] = {
#include "shader/fill.vert.inc"
  };

  const uint32_t fillFragShader[] = {
#include "shader/fill.frag.inc"
  };
  const uint32_t fillFragShaderAA[] = {
#include "shader/fill_edge_aa.frag.inc"
  };

  vk->fillVertShader = vknvg_createShaderModule(device, fillVertShader, sizeof(fillVertShader), allocator);
  vk->fillFragShader = vknvg_createShaderModule(device, fillFragShader, sizeof(fillFragShader), allocator);
  vk->fillFragShaderAA = vknvg_createShaderModule(device, fillFragShaderAA, sizeof(fillFragShaderAA), allocator);
  VkDeviceSize align = vk->gpuProperties.limits.minUniformBufferOffsetAlignment;

  vk->fragSize = (int) (sizeof(VKNVGfragUniforms) + align - sizeof(VKNVGfragUniforms) % align);

  vk->descLayout = vknvg_createDescriptorSetLayout(device, allocator);
  vk->pipelineLayout = vknvg_createPipelineLayout(device, vk->descLayout, allocator);

  const unsigned char white_px[4] = {0xff, 0xff, 0xff, 0xff};
  memset(&vk->dummyTexture, 0, sizeof(vk->dummyTexture));
  if (!vknvg_createTextureInto(vk, &vk->dummyTexture, NVG_TEXTURE_RGBA, 1, 1, 0, white_px)) {
    return 0;
  }
  return 1;
}

static int vknvg_createTextureInto(VKNVGcontext *vk, VKNVGtexture *tex, int type, int w, int h, int imageFlags, const unsigned char *data) {
  VkDevice device = vk->createInfo.device;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;

  VkImageCreateInfo image_createInfo = {VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
  image_createInfo.pNext = nullptr;
  image_createInfo.imageType = VK_IMAGE_TYPE_2D;
  if (type == NVG_TEXTURE_RGBA) {
    image_createInfo.format = VK_FORMAT_R8G8B8A8_UNORM;
  } else {
    image_createInfo.format = VK_FORMAT_R8_UNORM;
  }

  image_createInfo.extent.width = w;
  image_createInfo.extent.height = h;
  image_createInfo.extent.depth = 1;
  image_createInfo.mipLevels = 1;
  image_createInfo.arrayLayers = 1;
  image_createInfo.samples = VK_SAMPLE_COUNT_1_BIT;
  image_createInfo.tiling = VK_IMAGE_TILING_LINEAR;
  image_createInfo.initialLayout = VK_IMAGE_LAYOUT_PREINITIALIZED;
  image_createInfo.usage = VK_IMAGE_USAGE_SAMPLED_BIT;
  image_createInfo.queueFamilyIndexCount = 0;
  image_createInfo.pQueueFamilyIndices = nullptr;
  image_createInfo.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
  image_createInfo.flags = 0;

  VkMemoryAllocateInfo mem_alloc = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
  mem_alloc.allocationSize = 0;

  VkImage mappableImage;
  VkDeviceMemory mappableMemory;

  NVGVK_CHECK_RESULT(vkCreateImage(device, &image_createInfo, allocator, &mappableImage));

  VkMemoryRequirements mem_reqs;
  vkGetImageMemoryRequirements(device, mappableImage, &mem_reqs);

  mem_alloc.allocationSize = mem_reqs.size;

  VkResult res = vknvg_memory_type_from_properties(vk->memoryProperties, mem_reqs.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, &mem_alloc.memoryTypeIndex);
  assert(res == VK_SUCCESS);

  NVGVK_CHECK_RESULT(vkAllocateMemory(device, &mem_alloc, allocator, &mappableMemory));

  NVGVK_CHECK_RESULT(vkBindImageMemory(device, mappableImage, mappableMemory, 0));

  VkSamplerCreateInfo samplerCreateInfo = {VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO};
  if (imageFlags & NVG_IMAGE_NEAREST) {
    samplerCreateInfo.magFilter = VK_FILTER_NEAREST;
    samplerCreateInfo.minFilter = VK_FILTER_NEAREST;
  } else {
    samplerCreateInfo.magFilter = VK_FILTER_LINEAR;
    samplerCreateInfo.minFilter = VK_FILTER_LINEAR;
  }
  samplerCreateInfo.mipmapMode = VK_SAMPLER_MIPMAP_MODE_NEAREST;
  if (imageFlags & NVG_IMAGE_REPEATX) {
    samplerCreateInfo.addressModeU = VK_SAMPLER_ADDRESS_MODE_MIRRORED_REPEAT;
    samplerCreateInfo.addressModeV = VK_SAMPLER_ADDRESS_MODE_MIRRORED_REPEAT;
    samplerCreateInfo.addressModeW = VK_SAMPLER_ADDRESS_MODE_MIRRORED_REPEAT;
  } else {
    samplerCreateInfo.addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    samplerCreateInfo.addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    samplerCreateInfo.addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
  }
  samplerCreateInfo.mipLodBias = 0.0;
  samplerCreateInfo.anisotropyEnable = VK_FALSE;
  samplerCreateInfo.maxAnisotropy = 1;
  samplerCreateInfo.compareEnable = VK_FALSE;
  samplerCreateInfo.compareOp = VK_COMPARE_OP_NEVER;
  samplerCreateInfo.minLod = 0.0;
  samplerCreateInfo.maxLod = 0.0;
  samplerCreateInfo.borderColor = VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE;

  /* create sampler */
  NVGVK_CHECK_RESULT(vkCreateSampler(device, &samplerCreateInfo, allocator, &tex->sampler));

  VkImageViewCreateInfo view_info = {VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};
  view_info.pNext = nullptr;
  view_info.image = mappableImage;
  view_info.viewType = VK_IMAGE_VIEW_TYPE_2D;
  view_info.format = image_createInfo.format;
  view_info.components.r = VK_COMPONENT_SWIZZLE_R;
  view_info.components.g = VK_COMPONENT_SWIZZLE_G;
  view_info.components.b = VK_COMPONENT_SWIZZLE_B;
  view_info.components.a = VK_COMPONENT_SWIZZLE_A;
  view_info.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
  view_info.subresourceRange.baseMipLevel = 0;
  view_info.subresourceRange.levelCount = 1;
  view_info.subresourceRange.baseArrayLayer = 0;
  view_info.subresourceRange.layerCount = 1;

  VkImageView image_view;
  NVGVK_CHECK_RESULT(vkCreateImageView(device, &view_info, allocator, &image_view));

  tex->height = h;
  tex->width = w;
  tex->image = mappableImage;
  tex->view = image_view;
  tex->mem = mappableMemory;
  tex->imageLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
  tex->type = type;
  tex->flags = imageFlags;
  if (data) {
    vknvg_UpdateTexture(device, tex, 0, 0, w, h, data);
  }
  else{
    int tx_format=1;
    if(type == NVG_TEXTURE_RGBA)tx_format=4;
    size_t texture_size = w * h * tx_format * sizeof(uint8_t);
    uint8_t *generated_texture = (uint8_t*)malloc(texture_size);
    for (uint32_t i = 0; i < (uint32_t) w; ++i){
        for (uint32_t j = 0; j < (uint32_t) h; ++j){
            size_t pixel = (i + j * w) * tx_format * sizeof(uint8_t);
            if (type == NVG_TEXTURE_RGBA) {
              generated_texture[pixel + 0] = 0x00;
              generated_texture[pixel + 1] = 0x00;
              generated_texture[pixel + 2] = 0x00;
              generated_texture[pixel + 3] = 0x00;
            }else generated_texture[pixel + 0] = 0x00;
        }
    }
    vknvg_UpdateTexture(device, tex, 0, 0, w, h, generated_texture);
    free(generated_texture);
  }

  if (vk->createInfo.uploadCmdBuffer != VK_NULL_HANDLE) {
    vknvg_InitTexture(vk->createInfo.uploadCmdBuffer, vk->queue, tex);
  } else {
    uint32_t currentFrame = *vk->createInfo.currentFrame;
    vknvg_InitTexture(vk->createInfo.cmdBuffer[currentFrame], vk->queue, tex);
  }

  return 1;
}

static int vknvg_renderCreateTexture(void *uptr, int type, int w, int h, int imageFlags, const unsigned char *data) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;
  VKNVGtexture *tex = vknvg_allocTexture(vk);
  if (!tex) {
    return 0;
  }
  if (!vknvg_createTextureInto(vk, tex, type, w, h, imageFlags, data)) {
    return 0;
  }
  return vknvg_textureId(vk, tex);
}
static void vknvg_flushDeferredTextures(VKNVGcontext *vk) {
  for (int i = 0; i < vk->ndeferred; i++) {
    vknvg_deleteTexture(vk, &vk->deferred[i]);
  }
  vk->ndeferred = 0;
}

static int vknvg_renderDeleteTexture(void *uptr, int image) {

  VKNVGcontext *vk = (VKNVGcontext *)uptr;

  VKNVGtexture *tex = vknvg_findTexture(vk, image);
  if (tex == nullptr) {
    return 0;
  }
  // Keep the Vulkan objects alive until the frame that may reference them
  // has completed; free the slot (id) right away.
  if (vk->ndeferred + 1 > vk->cdeferred) {
    int cdeferred = vknvg_maxi(vk->ndeferred + 1, 8) * 2;
    VKNVGtexture *d = (VKNVGtexture *)realloc(vk->deferred, sizeof(VKNVGtexture) * cdeferred);
    if (d == nullptr) {
      return vknvg_deleteTexture(vk, tex); // out of memory: old behaviour
    }
    vk->deferred = d;
    vk->cdeferred = cdeferred;
  }
  vk->deferred[vk->ndeferred++] = *tex;
  memset(tex, 0, sizeof(*tex));
  return 1;
}
static int vknvg_renderUpdateTexture(void *uptr, int image, int x, int y, int w, int h, const unsigned char *data) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;

  VKNVGtexture *tex = vknvg_findTexture(vk, image);
  if (tex == nullptr) {
    return 0;
  }
  vknvg_UpdateTexture(vk->createInfo.device, tex, x, y, w, h, data);
  return 1;
}
static int vknvg_renderGetTextureSize(void *uptr, int image, int *w, int *h) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;
  VKNVGtexture *tex = vknvg_findTexture(vk, image);
  if (tex) {
    *w = tex->width;
    *h = tex->height;
    return 1;
  }
  return 0;
}
static void vknvg_renderViewport(void *uptr, float width, float height, float devicePixelRatio) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;
  // When not inside an explicit multi-pass host frame, nvgBeginFrame marks a
  // fresh Vulkan frame where the caller has waited on the previous fence.
  if (!vk->inHostFrame) {
    vknvg_flushDeferredTextures(vk);
    vknvg_flushDeferredResources(vk);
    vk->frameVertBase = 0;
    vk->frameUniformBase = 0;
    vk->frameCallBase = 0;
  }
  vk->view[0] = width;
  vk->view[1] = height;
}
static void vknvg_renderCancel(void *uptr) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;

  vk->nverts = 0;
  vk->npaths = 0;
  vk->ncalls = 0;
  vk->nuniforms = 0;
}

static void vknvg_renderFlush(void *uptr) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;
  VkDevice device = vk->createInfo.device;
  uint32_t currentFrame = *vk->createInfo.currentFrame;
  VkPhysicalDeviceMemoryProperties memoryProperties = vk->memoryProperties;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;

  if(vk->vertexBuffer == nullptr){
    uint32_t maxFramesInFlight = vk->createInfo.swapchainImageCount;
    vk->vertexBuffer = (VKNVGBuffer*)calloc(maxFramesInFlight, sizeof(VKNVGBuffer));
    vk->fragUniformBuffer = (VKNVGBuffer*)calloc(maxFramesInFlight, sizeof(VKNVGBuffer));
    vk->vertUniformBuffer = (VKNVGBuffer*)calloc(maxFramesInFlight, sizeof(VKNVGBuffer));
  }

  int i;
  if (vk->ncalls > 0) {
    VkFlags flags = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    uint32_t vertBase = vk->inHostFrame ? vk->frameVertBase : 0;
    uint32_t uniformBase = vk->inHostFrame ? vk->frameUniformBase : 0;
    uint32_t callBase = vk->inHostFrame ? vk->frameCallBase : 0;

    vknvg_AppendBuffer(vk, &vk->vertexBuffer[currentFrame], VK_BUFFER_USAGE_VERTEX_BUFFER_BIT, flags,
                       vk->verts, (uint32_t)(vk->nverts * sizeof(vk->verts[0])),
                       65536u * (uint32_t)sizeof(NVGvertex), &vertBase, (uint32_t)sizeof(NVGvertex));
    vknvg_AppendBuffer(vk, &vk->fragUniformBuffer[currentFrame], VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT, flags,
                       vk->uniforms, (uint32_t)(vk->nuniforms * vk->fragSize),
                       2048u * (uint32_t)vk->fragSize, &uniformBase, (uint32_t)vk->fragSize);
    if (!vk->vertUniformBuffer[currentFrame].initialised || !vk->inHostFrame || vk->frameCallBase == 0) {
      vknvg_UpdateBuffer(device, allocator, &vk->vertUniformBuffer[currentFrame], memoryProperties, VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT, flags, vk->view, sizeof(vk->view));
    }
    vk->currentPipeline = nullptr;

    if (callBase + vk->ncalls > vk->cdescPool) {
      if (vk->descPool != VK_NULL_HANDLE) {
        if (vk->inHostFrame) {
          vknvg_deferDescPool(vk, vk->descPool);
        } else {
          vkDestroyDescriptorPool(device, vk->descPool, allocator);
        }
        vk->descPool = VK_NULL_HANDLE;
      }
      uint32_t newCap = (uint32_t)vknvg_maxi((int)(callBase + vk->ncalls), vknvg_maxi((int)(vk->cdescPool * 2), 512));
      vk->descPool = vknvg_createDescriptorPool(device, newCap * vk->createInfo.swapchainImageCount, allocator);

      VkDescriptorSetAllocateInfo alloc_info[1] = {
              {VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, nullptr, vk->descPool, 1, &vk->descLayout},
      };

      free(vk->uniformDescriptorSet1);
      free(vk->uniformDescriptorSet2);
      vk->uniformDescriptorSet1 = (VkDescriptorSet *) calloc(newCap * vk->createInfo.swapchainImageCount, sizeof(VkDescriptorSet));
      vk->uniformDescriptorSet2 = (VkDescriptorSet *) calloc(newCap * vk->createInfo.swapchainImageCount, sizeof(VkDescriptorSet));

      for (i = 0; i < (int)(newCap * vk->createInfo.swapchainImageCount); i++) {
        NVGVK_CHECK_RESULT(vkAllocateDescriptorSets(device, alloc_info, &vk->uniformDescriptorSet1[i]))
        NVGVK_CHECK_RESULT(vkAllocateDescriptorSets(device, alloc_info, &vk->uniformDescriptorSet2[i]))
      }

      vk->cdescPool = newCap;
      callBase = 0;
    }

    vk->batchVertBase = vertBase;
    vk->batchUniformBaseBytes = uniformBase * (uint32_t)vk->fragSize;
    uint32_t descriptor_offset = vk->cdescPool * currentFrame + callBase; // ensure descriptor sets don't clash
    for (i = 0; i < (int)vk->ncalls; i++) {
      VKNVGcall *call = &vk->calls[i];
      if (call->type == VKNVG_FILL) {
        vknvg_fill(vk, call, descriptor_offset + (uint32_t)i);
      } else if (call->type == VKNVG_CONVEXFILL) {
        vknvg_convexFill(vk, call, descriptor_offset + (uint32_t)i);
      } else if (call->type == VKNVG_STROKE) {
        vknvg_stroke(vk, call, descriptor_offset + (uint32_t)i);
      } else if (call->type == VKNVG_TRIANGLES) {
        vknvg_triangles(vk, call, descriptor_offset + (uint32_t)i);
      }
    }

    if (vk->inHostFrame) {
      vk->frameVertBase = vertBase + (uint32_t)vk->nverts;
      vk->frameUniformBase = uniformBase + (uint32_t)vk->nuniforms;
      vk->frameCallBase = callBase + vk->ncalls;
    }
  }
  // Reset calls
  vk->nverts = 0;
  vk->npaths = 0;
  vk->ncalls = 0;
  vk->nuniforms = 0;
}
static void vknvg_renderFill(void *uptr, NVGpaint *paint, NVGcompositeOperationState compositeOperation, NVGscissor *scissor, float fringe,
                             const float *bounds, const NVGpath *paths, int npaths) {

  VKNVGcontext *vk = (VKNVGcontext *)uptr;
  VKNVGcall *call = vknvg_allocCall(vk);
  NVGvertex *quad;
  VKNVGfragUniforms *frag;
  int i, maxverts, offset;

  if (call == NULL)
    return;

  call->type = VKNVG_FILL;
  call->triangleCount = 4;
  call->pathOffset = vknvg_allocPaths(vk, npaths);
  if (call->pathOffset == -1)
    goto error;
  call->pathCount = npaths;
  call->image = paint->image;
  call->compositOperation = compositeOperation;

  if (npaths == 1 && paths[0].convex) {
    call->type = VKNVG_CONVEXFILL;
    call->triangleCount = 0; // Bounding box fill quad not needed for convex fill
  }

  // Allocate vertices for all the paths.
#ifndef USE_TOPOLOGY_TRIANGLE_FAN
  maxverts = vknvg_maxVertCountList(paths, npaths) + call->triangleCount;
#else
  maxverts = vknvg_maxVertCount(paths, npaths) + call->triangleCount;
#endif
  offset = vknvg_allocVerts(vk, maxverts);
  if (offset == -1)
    goto error;

  for (i = 0; i < npaths; i++) {
    VKNVGpath *copy = &vk->paths[call->pathOffset + i];
    const NVGpath *path = &paths[i];
    memset(copy, 0, sizeof(VKNVGpath));
#ifndef USE_TOPOLOGY_TRIANGLE_FAN
    if (path->nfill > 2) {
      copy->fillOffset = offset;
      copy->fillCount = (path->nfill - 2) * 3;
      int j;
      for (j = 0; j < path->nfill -2; j++) {
        vk->verts[offset] = path->fill[0];
        vk->verts[offset+1] = path->fill[j+1];
        vk->verts[offset+2] = path->fill[j+2];
        offset += 3;
      }
    }
#else
    if (path->nfill > 0) {
      copy->fillOffset = offset;
      copy->fillCount = path->nfill;
      memcpy(&vk->verts[offset], path->fill, sizeof(NVGvertex) * path->nfill);
      offset += path->nfill;
    }
#endif
    if (path->nstroke > 0) {
      copy->strokeOffset = offset;
      copy->strokeCount = path->nstroke;
      memcpy(&vk->verts[offset], path->stroke, sizeof(NVGvertex) * path->nstroke);
      offset += path->nstroke;
    }
  }

  // Setup uniforms for draw calls
  if (call->type == VKNVG_FILL) {
    // Quad
    call->triangleOffset = offset;
    quad = &vk->verts[call->triangleOffset];
    vknvg_vset(&quad[0], bounds[2], bounds[3], 0.5f, 1.0f);
    vknvg_vset(&quad[1], bounds[2], bounds[1], 0.5f, 1.0f);
    vknvg_vset(&quad[2], bounds[0], bounds[3], 0.5f, 1.0f);
    vknvg_vset(&quad[3], bounds[0], bounds[1], 0.5f, 1.0f);

    call->uniformOffset = vknvg_allocFragUniforms(vk, 2);
    if (call->uniformOffset == -1)
      goto error;
    // Simple shader for stencil
    frag = vknvg_fragUniformPtr(vk, call->uniformOffset);
    memset(frag, 0, sizeof(*frag));
    frag->strokeThr = -1.0f;
    frag->type = NSVG_SHADER_SIMPLE;
    // Fill shader
    vknvg_convertPaint(vk, vknvg_fragUniformPtr(vk, call->uniformOffset + vk->fragSize), paint, scissor, fringe, fringe, -1.0f);
  } else {
    call->uniformOffset = vknvg_allocFragUniforms(vk, 1);
    if (call->uniformOffset == -1)
      goto error;
    // Fill shader
    vknvg_convertPaint(vk, vknvg_fragUniformPtr(vk, call->uniformOffset), paint, scissor, fringe, fringe, -1.0f);
  }

  return;

error:
  // We get here if call alloc was ok, but something else is not.
  // Roll back the last call to prevent drawing it.
  if (vk->ncalls > 0)
    vk->ncalls--;
}

static void vknvg_renderStroke(void *uptr, NVGpaint *paint, NVGcompositeOperationState compositeOperation, NVGscissor *scissor, float fringe,
                               float strokeWidth, const NVGpath *paths, int npaths) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;
  VKNVGcall *call = vknvg_allocCall(vk);
  int i, maxverts, offset;

  if (call == NULL)
    return;

  call->type = VKNVG_STROKE;
  call->pathOffset = vknvg_allocPaths(vk, npaths);
  if (call->pathOffset == -1)
    goto error;
  call->pathCount = npaths;
  call->image = paint->image;
  call->compositOperation = compositeOperation;

  // Allocate vertices for all the paths.
  maxverts = vknvg_maxVertCount(paths, npaths);
  offset = vknvg_allocVerts(vk, maxverts);
  if (offset == -1)
    goto error;

  for (i = 0; i < npaths; i++) {
    VKNVGpath *copy = &vk->paths[call->pathOffset + i];
    const NVGpath *path = &paths[i];
    memset(copy, 0, sizeof(VKNVGpath));
    if (path->nstroke) {
      copy->strokeOffset = offset;
      copy->strokeCount = path->nstroke;
      memcpy(&vk->verts[offset], path->stroke, sizeof(NVGvertex) * path->nstroke);
      offset += path->nstroke;
    }
  }

  if (vk->flags & NVG_STENCIL_STROKES) {
    // Fill shader
    call->uniformOffset = vknvg_allocFragUniforms(vk, 2);
    if (call->uniformOffset == -1)
      goto error;

    vknvg_convertPaint(vk, vknvg_fragUniformPtr(vk, call->uniformOffset), paint, scissor, strokeWidth, fringe, -1.0f);
    vknvg_convertPaint(vk, vknvg_fragUniformPtr(vk, call->uniformOffset + vk->fragSize), paint, scissor, strokeWidth, fringe, 1.0f - 0.5f / 255.0f);

  } else {
    // Fill shader
    call->uniformOffset = vknvg_allocFragUniforms(vk, 1);
    if (call->uniformOffset == -1)
      goto error;
    vknvg_convertPaint(vk, vknvg_fragUniformPtr(vk, call->uniformOffset), paint, scissor, strokeWidth, fringe, -1.0f);
  }

  return;

error:
  // We get here if call alloc was ok, but something else is not.
  // Roll back the last call to prevent drawing it.
  if (vk->ncalls > 0)
    vk->ncalls--;
}

static void vknvg_renderTriangles(void *uptr, NVGpaint *paint, NVGcompositeOperationState compositeOperation, NVGscissor *scissor,
                                  const NVGvertex *verts, int nverts, float fringe) {
  VKNVGcontext *vk = (VKNVGcontext *)uptr;

  VKNVGcall *call = vknvg_allocCall(vk);
  VKNVGfragUniforms *frag;

  if (call == nullptr)
    return;

  call->type = VKNVG_TRIANGLES;
  call->image = paint->image;
  call->compositOperation = compositeOperation;

  // Allocate vertices for all the paths.
  call->triangleOffset = vknvg_allocVerts(vk, nverts);
  if (call->triangleOffset == -1)
    goto error;
  call->triangleCount = nverts;

  memcpy(&vk->verts[call->triangleOffset], verts, sizeof(NVGvertex) * nverts);

  // Fill shader
  call->uniformOffset = vknvg_allocFragUniforms(vk, 1);
  if (call->uniformOffset == -1)
    goto error;
  frag = vknvg_fragUniformPtr(vk, call->uniformOffset);
  vknvg_convertPaint(vk, frag, paint, scissor, 1.0f, fringe, -1.0f);
  frag->type = NSVG_SHADER_IMG;

  return;

error:
  // We get here if call alloc was ok, but something else is not.
  // Roll back the last call to prevent drawing it.
  if (vk->ncalls > 0)
    vk->ncalls--;
}

static void vknvg_renderDelete(void *uptr) {

  VKNVGcontext *vk = (VKNVGcontext *)uptr;

  VkDevice device = vk->createInfo.device;
  const VkAllocationCallbacks *allocator = vk->createInfo.allocator;

  for (int i = 0; i < vk->ntextures; i++) {
    if (vk->textures[i].image != VK_NULL_HANDLE) {
      vknvg_deleteTexture(vk, &vk->textures[i]);
    }
  }
  vknvg_deleteTexture(vk, &vk->dummyTexture);
  vknvg_flushDeferredTextures(vk);
  vknvg_flushDeferredResources(vk);
  free(vk->deferred);
  vk->deferred = nullptr;
  vk->cdeferred = 0;
  free(vk->deferredBuffers);
  vk->deferredBuffers = nullptr;
  vk->cdeferredBuffers = 0;
  free(vk->deferredDescPools);
  vk->deferredDescPools = nullptr;
  vk->cdeferredDescPools = 0;

  for (int i = 0; i < vk->createInfo.swapchainImageCount; i++) {
    if (vk->vertexBuffer != nullptr) {
      vknvg_destroyBuffer(device, allocator, &vk->vertexBuffer[i]);
    }
    if (vk->fragUniformBuffer != nullptr) {
      vknvg_destroyBuffer(device, allocator, &vk->fragUniformBuffer[i]);
    }
    if (vk->vertUniformBuffer != nullptr) {
      vknvg_destroyBuffer(device, allocator, &vk->vertUniformBuffer[i]);
    }
  }

  vkDestroyShaderModule(device, vk->fillVertShader, allocator);
  vkDestroyShaderModule(device, vk->fillFragShader, allocator);
  vkDestroyShaderModule(device, vk->fillFragShaderAA, allocator);

  vkDestroyDescriptorPool(device, vk->descPool, allocator);
  vkDestroyDescriptorSetLayout(device, vk->descLayout, allocator);
  vkDestroyPipelineLayout(device, vk->pipelineLayout, allocator);

  for (int i = 0; i < vk->npipelines; i++) {
    vkDestroyPipeline(device, vk->pipelines[i].pipeline, allocator);
  }

  free(vk->vertexBuffer);
  free(vk->fragUniformBuffer);
  free(vk->vertUniformBuffer);

  free(vk->uniformDescriptorSet1);
  free(vk->uniformDescriptorSet2);

  free(vk->textures);
  free(vk->pipelines);
  free(vk->calls);
  free(vk->paths);
  free(vk->verts);
  free(vk->uniforms);
  free(vk);
}

NVGcontext *nvgCreateVk(VKNVGCreateInfo createInfo, int flags, VkQueue queue) {
  NVGparams params;
  NVGcontext *ctx = nullptr;
  VKNVGcontext *vk = (VKNVGcontext *)malloc(sizeof(VKNVGcontext));
  if (vk == nullptr)
    goto error;
  memset(vk, 0, sizeof(VKNVGcontext));

  memset(&params, 0, sizeof(params));
  params.renderCreate = vknvg_renderCreate;
  params.renderCreateTexture = vknvg_renderCreateTexture;
  params.renderDeleteTexture = vknvg_renderDeleteTexture;
  params.renderUpdateTexture = vknvg_renderUpdateTexture;
  params.renderGetTextureSize = vknvg_renderGetTextureSize;
  params.renderViewport = vknvg_renderViewport;
  params.renderCancel = vknvg_renderCancel;
  params.renderFlush = vknvg_renderFlush;
  params.renderFill = vknvg_renderFill;
  params.renderStroke = vknvg_renderStroke;
  params.renderTriangles = vknvg_renderTriangles;
  params.renderDelete = vknvg_renderDelete;
  params.userPtr = vk;
  params.edgeAntiAlias = flags & NVG_ANTIALIAS ? 1 : 0;

  vk->flags = flags;
  vk->createInfo = createInfo;
  vk->queue = queue;

  ctx = nvgCreateInternal(&params);
  if (ctx == nullptr)
    goto error;

  return ctx;

error:
  // 'gl' is freed by nvgDeleteInternal.
  if (ctx != nullptr)
    nvgDeleteInternal(ctx);
  return nullptr;
}
void nvgDeleteVk(NVGcontext *ctx) {
  nvgDeleteInternal(ctx);
}

void vknvgBeginHostFrame(NVGcontext *ctx) {
  if (ctx == nullptr) return;
  NVGparams *params = nvgInternalParams(ctx);
  if (params == nullptr || params->userPtr == nullptr) return;
  VKNVGcontext *vk = (VKNVGcontext *)params->userPtr;
  vknvg_flushDeferredTextures(vk);
  vknvg_flushDeferredResources(vk);
  vk->inHostFrame = 1;
  vk->frameVertBase = 0;
  vk->frameUniformBase = 0;
  vk->frameCallBase = 0;
  vk->nRoundedClips = 0;
  vk->shadowMode = VKNVG_SHADOW_NONE;
}

void vknvgEndHostFrame(NVGcontext *ctx) {
  if (ctx == nullptr) return;
  NVGparams *params = nvgInternalParams(ctx);
  if (params == nullptr || params->userPtr == nullptr) return;
  VKNVGcontext *vk = (VKNVGcontext *)params->userPtr;
  vk->inHostFrame = 0;
  vk->nRoundedClips = 0;
  vk->shadowMode = VKNVG_SHADOW_NONE;
}

void vknvgSetRoundedClip(NVGcontext *ctx, int count, const VKNVGRoundedClip *clips) {
  if (ctx == nullptr) return;
  NVGparams *params = nvgInternalParams(ctx);
  if (params == nullptr || params->userPtr == nullptr) return;
  VKNVGcontext *vk = (VKNVGcontext *)params->userPtr;
  if (count <= 0 || clips == nullptr) {
    vk->nRoundedClips = 0;
    return;
  }
  int n = count > 2 ? 2 : count;
  memcpy(vk->roundedClips, clips, sizeof(VKNVGRoundedClip) * (size_t)n);
  vk->nRoundedClips = n;
}

void vknvgSetShadowMode(NVGcontext *ctx, int mode, const float radii[4]) {
  if (ctx == nullptr) return;
  NVGparams *params = nvgInternalParams(ctx);
  if (params == nullptr || params->userPtr == nullptr) return;
  VKNVGcontext *vk = (VKNVGcontext *)params->userPtr;
  vk->shadowMode = mode;
  if (radii != nullptr) {
    memcpy(vk->shadowRadii, radii, sizeof(float) * 4);
  } else {
    memset(vk->shadowRadii, 0, sizeof(float) * 4);
  }
}

#if !defined(__cplusplus) || defined(NANOVG_VK_NO_nullptrPTR)
#undef nullptr
#endif
#endif
